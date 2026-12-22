"""Scratch-copy `dotnet restore` orchestration for NuGet projects lacking a lock or assets file."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from vulnscanner.plugin import Component, Event, Found, RepoContext, ScanError

from ._kit import read_text

Restored = Callable[[str], dict[str, object] | None]
ParseFn = Callable[[Path, list[str], Restored | None], tuple[list[Component], list[str]]]


def _restore_project(ctx: RepoContext, copy: Path, rel: str, notes: list[str]) -> dict[str, object] | None:
    if any("dotnet" in n and "not found" in n for n in notes):
        return None
    ctx.on_event(Event("phase", f"Restoring {rel}…"))
    try:
        res = ctx.runner.run(["dotnet", "restore", str(copy / rel)], cancel=ctx.cancel, timeout=900, cwd=str(copy))
    except ScanError as e:
        notes.append(f"--restore: {e} ({e.hint})" if e.hint else f"--restore: {e}")
        return None
    if res.returncode != 0:
        last = (res.stderr or res.stdout.decode(errors="replace")).strip().splitlines()[-1:] or ["?"]
        notes.append(f"--restore: `dotnet restore {rel}` failed: {last[0][:300]}")
        return None
    assets_path = copy / PurePosixPath(rel).parent / "obj" / "project.assets.json"
    try:
        data = json.loads(read_text(assets_path))
    except (OSError, ValueError) as e:
        notes.append(f"--restore: {rel} has no readable project.assets.json after restoring: {e}")
        return None
    return data if isinstance(data, dict) else None


def scan_restored(ctx: RepoContext, files: list[str], parse_fn: ParseFn) -> Found:
    notes: list[str] = []
    with ctx.scratch_copy() as copy:
        comps, warnings = parse_fn(ctx.root, files, lambda rel: _restore_project(ctx, copy, rel, notes))
    return Found(comps, warnings + notes)
