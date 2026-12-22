"""Scratch-copy `dotnet restore` orchestration for NuGet projects lacking a lock or assets file."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from vulnscanner.plugin import Component, Event, Found, RepoContext, ScanError

from ._kit import read_text

Restored = Callable[[str], dict[str, object] | None]
ParseFn = Callable[[Path, list[str], Restored | None], tuple[list[Component], list[str]]]

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_URL_USERINFO = re.compile(r"(://)([^/\s]+)@")
_TEMP_PATH = re.compile(
    r"(?:[A-Za-z]:[\\/][^\s'\"<>|]*?[\\/]Temp[\\/][^\s'\"<>|]*"
    r"|/(?:tmp|var/tmp|private/tmp|var/folders|private/var/folders)/[^\s'\"<>|]*)",
    re.IGNORECASE,
)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


def _sanitize_diagnostic(text: str, scratch_root: Path) -> str:
    cleaned = _ANSI_ESCAPE.sub("", text)
    cleaned = _URL_USERINFO.sub(r"\1***@", cleaned)
    roots = {str(scratch_root), scratch_root.as_posix()}
    try:
        resolved = scratch_root.resolve()
        roots.update((str(resolved), resolved.as_posix()))
    except OSError:
        pass
    for root in sorted(roots, key=len, reverse=True):
        if root:
            cleaned = re.sub(re.escape(root), "<scratch>", cleaned, flags=re.IGNORECASE)
    cleaned = _TEMP_PATH.sub("<temp>", cleaned)
    cleaned = _CONTROL_CHARS.sub(" ", cleaned).strip()
    return cleaned[:300] or "?"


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
        detail = _sanitize_diagnostic(last[0], copy)
        notes.append(f"--restore: `dotnet restore {rel}` failed: {detail}")
        return None
    assets_path = copy / PurePosixPath(rel).parent / "obj" / "project.assets.json"
    try:
        data = json.loads(read_text(assets_path))
    except (OSError, ValueError) as e:
        detail = _sanitize_diagnostic(str(e), copy)
        notes.append(f"--restore: {rel} has no readable project.assets.json after restoring: {detail}")
        return None
    return data if isinstance(data, dict) else None


def scan_restored(ctx: RepoContext, files: list[str], parse_fn: ParseFn) -> Found:
    notes: list[str] = []
    with ctx.scratch_copy() as copy:
        comps, warnings = parse_fn(ctx.root, files, lambda rel: _restore_project(ctx, copy, rel, notes))
    return Found(comps, warnings + notes)
