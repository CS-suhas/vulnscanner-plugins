"""NuGet dependencies. Per project the most accurate source wins: packages.lock.json (committed, full graph) >
obj/project.assets.json (last restore, full graph) > the project file (direct references only, versions may
be ranges; a warning names those projects). packages.config and *.deps.json files (published applications) are
read as they are; deps.json "project" entries are the repository's own code and are skipped.

XML is parsed with xml.etree.ElementTree; the bundled expat (>= 2.4.1) refuses entity-expansion attacks."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET  # see module docstring
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from vulnscanner.plugin import Component, Event, Found, Plugin, RepoContext, ScanError, component

from . import __version__
from ._kit import Scanner, name_of

ECO = "NuGet"
LOCK, ASSETS, MANIFEST = 3, 2, 1


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml(path: Path) -> ET.Element | None:
    try:
        return ET.parse(path).getroot()  # noqa: S314  # see module docstring
    except (ET.ParseError, OSError):
        return None


def normalize_version(v: str) -> str:
    """The lowest version a manifest range or floating version allows (what NuGet resolves by default)."""
    v = v.strip()
    if v[:1] in "[(":
        v = v.strip("[]() ").split(",")[0].strip()
    if v.endswith("*"):
        parts = [p for p in v[:-1].split(".") if p]
        v = ".".join(parts + ["0"] * (3 - len(parts)))
    return v


def central_versions(root: Path, project_dir: Path) -> dict[str, str]:
    """PackageVersion entries of the nearest Directory.Packages.props at or above project_dir."""
    d = project_dir
    while True:
        props = d / "Directory.Packages.props"
        if props.is_file() and (x := _xml(props)) is not None:
            return {
                e.get("Include", "").lower(): e.get("Version", "")
                for e in x.iter()
                if _local(e.tag) == "PackageVersion" and e.get("Include")
            }
        if d in (root, d.parent):
            return {}
        d = d.parent


def from_project(root: Path, rel: str) -> list[tuple[str, str]]:
    x = _xml(root / rel)
    if x is None:
        return []
    cpm = central_versions(root, (root / rel).parent)
    out = []
    for e in x.iter():
        name = e.get("Include") or e.get("Update") or ""
        if _local(e.tag) != "PackageReference" or not name:
            continue
        version = e.get("VersionOverride") or e.get("Version") or ""
        for child in e:
            if _local(child.tag) in ("Version", "VersionOverride") and child.text:
                version = child.text
        version = version or cpm.get(name.lower(), "")
        if version and "$(" not in version:
            out.append((name, normalize_version(version)))
    return out


def from_lock(data: dict[str, object]) -> list[tuple[str, str, str]]:
    out = []
    for deps in (data.get("dependencies") or {}).values():  # type: ignore[attr-defined]
        for name, d in deps.items():
            if d.get("type") != "Project" and d.get("resolved"):
                rel = "direct" if d.get("type") == "Direct" else "transitive"
                out.append((name, str(d["resolved"]), rel))
    return out


def from_assets(data: dict[str, object]) -> list[tuple[str, str, str]]:
    project = data.get("project") or {}
    direct = {
        k.lower()
        for fw in (project.get("frameworks") or {}).values()  # type: ignore[attr-defined]
        for k in (fw.get("dependencies") or {})
    }
    out = []
    for key, lib in (data.get("libraries") or {}).items():  # type: ignore[attr-defined]
        name, _, version = key.partition("/")
        if lib.get("type") == "package":
            out.append((name, version, "direct" if name.lower() in direct else "transitive"))
    return out


def from_deps_json(root: Path, rel: str) -> list[Component]:
    try:
        libs = json.loads((root / rel).read_text(encoding="utf-8-sig")).get("libraries") or {}
    except (OSError, ValueError, AttributeError):
        return []
    out = []
    for key, lib in libs.items() if isinstance(libs, dict) else []:
        name, _, version = key.partition("/")
        if isinstance(lib, dict) and lib.get("type") in ("package", "runtimepack") and version:
            out.append(component(name.removeprefix("runtimepack."), version, ECO, rel))
    return out


Restored = Callable[[str], dict[str, object] | None]


def parse(root: Path, files: list[str], restored: Restored | None = None) -> tuple[list[Component], list[str]]:
    """Reads the NuGet files among files (relative to root). restored(project file) returns the project.assets.json
    of a project that has neither a lock file nor an assets file, after `dotnet restore` (or None)."""
    best: dict[str, tuple[int, str]] = {}  # project folder -> (rank, file)
    out: list[Component] = []
    for rel in files:
        p = PurePosixPath(rel)
        if p.name.endswith(".deps.json"):
            out += from_deps_json(root, rel)
            continue
        if p.name == "packages.config":
            x = _xml(root / rel)
            for e in x.iter() if x is not None else []:
                if _local(e.tag) == "package" and e.get("id") and e.get("version"):
                    out.append(component(e.get("id", ""), e.get("version", ""), ECO, rel, relation="direct"))
            continue
        rank, folder = {
            "packages.lock.json": (LOCK, p.parent),
            "project.assets.json": (ASSETS, p.parent.parent if p.parent.name == "obj" else p.parent),
        }.get(p.name, (MANIFEST if p.suffix.endswith("proj") else 0, p.parent))
        if rank and best.get(str(folder), (0, ""))[0] < rank:
            best[str(folder)] = (rank, rel)
    unresolved = []
    for proj, (rank, rel) in sorted(best.items()):
        if rank == MANIFEST and restored is not None and (data := restored(rel)) is not None:
            out += [component(n, v, ECO, f"{rel} (restored)", relation=r) for n, v, r in from_assets(data)]
            continue
        if rank == MANIFEST:
            unresolved.append(proj)
            out += [component(n, v, ECO, rel, relation="direct", resolved=False) for n, v in from_project(root, rel)]
            continue
        try:
            data = json.loads((root / rel).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            unresolved.append(proj)
            continue
        entries = from_lock(data) if rank == LOCK else from_assets(data)
        out += [component(n, v, ECO, rel, relation=r) for n, v, r in entries]
    warnings = []
    if unresolved:
        warnings.append(
            f"{len(unresolved)} .NET project(s) have no packages.lock.json or obj/project.assets.json, "
            "so only their direct references were checked; run `dotnet restore` first for the full graph: "
            + ", ".join(unresolved)
        )
    return out, warnings


def _claims(rel: str) -> bool:
    name = name_of(rel)
    return name in ("packages.lock.json", "project.assets.json", "packages.config") or name.endswith(
        (".csproj", ".fsproj", ".vbproj", ".deps.json")
    )


def scan(ctx: RepoContext, files: list[str]) -> Found:
    """parse(), and with --restore (not --offline: restoring downloads packages) `dotnet restore` of the projects
    without a lock or assets file, in a scratch copy of the repository: the repository is never written."""
    if not ctx.options.restore or ctx.options.offline:
        return Found(*parse(ctx.root, files))
    notes: list[str] = []
    with ctx.scratch_copy() as copy:

        def restored(rel: str) -> dict[str, object] | None:
            if any("dotnet" in n and "not found" in n for n in notes):
                return None
            ctx.on_event(Event("phase", f"Restoring {rel}…"))
            try:
                res = ctx.runner.run(
                    ["dotnet", "restore", str(copy / rel)], cancel=ctx.cancel, timeout=900, cwd=str(copy)
                )
            except ScanError as e:
                notes.append(f"--restore: {e} ({e.hint})" if e.hint else f"--restore: {e}")
                return None
            if res.returncode != 0:
                last = (res.stderr or res.stdout.decode(errors="replace")).strip().splitlines()[-1:] or ["?"]
                notes.append(f"--restore: `dotnet restore {rel}` failed: {last[0][:300]}")
                return None
            try:
                data = json.loads(
                    (copy / PurePosixPath(rel).parent / "obj" / "project.assets.json").read_text("utf-8-sig")
                )
            except (OSError, ValueError) as e:
                notes.append(f"--restore: {rel} has no readable project.assets.json after restoring: {e}")
                return None
            return data if isinstance(data, dict) else None

        comps, warnings = parse(ctx.root, files, restored)
    return Found(comps, warnings + notes)


plugin = Plugin(
    "nuget",
    __version__,
    (Scanner("nuget", (ECO,), _claims, scan),),
    description="NuGet: packages.lock.json, project.assets.json, *.csproj/.fsproj/.vbproj, packages.config, "
    "*.deps.json",
)
