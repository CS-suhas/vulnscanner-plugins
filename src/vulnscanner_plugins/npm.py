"""npm and pnpm lockfiles: package-lock.json (v1 nested "dependencies", v2/v3 flat "packages") and
pnpm-lock.yaml (v5 "/name/1.0.0", v6 "/name@1.0.0", v9 "name@1.0.0" keys; peer suffixes are dropped)."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from vulnscanner.plugin import Component, Found, Plugin, component

from . import __version__
from ._kit import Scanner, name_of

ECO = "npm"
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml")


def package_lock(data: dict[str, Any], rel: str) -> list[Component]:
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        root = packages.get("", {})
        direct = {
            *root.get("dependencies", {}),
            *root.get("devDependencies", {}),
            *root.get("optionalDependencies", {}),
        }
        for path, p in packages.items():
            if "node_modules/" not in path or p.get("link") or not p.get("version"):
                continue
            name = p.get("name") or path.rsplit("node_modules/", 1)[1]
            top = path == f"node_modules/{name}"
            rel_kind = "direct" if top and name in direct else "transitive"
            out.append(component(name, p["version"], ECO, rel, relation=rel_kind))
        return out

    def walk(deps: dict[str, Any], depth: int) -> None:
        for name, d in deps.items():
            if d.get("version") and not str(d["version"]).startswith(("file:", "link:")):
                out.append(component(name, d["version"], ECO, rel, relation="" if depth else "direct"))
            walk(d.get("dependencies") or {}, depth + 1)

    walk(data.get("dependencies") or {}, 0)
    return out


PNPM_KEY = re.compile(r"^/?(?P<name>(?:@[^/@]+/)?[^/@(]+)[@/](?P<version>[^/(_@]+)")


def pnpm_lock(data: dict[str, Any], rel: str) -> list[Component]:
    direct = set()
    importers = data.get("importers") or {".": data}
    for imp in importers.values():
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            direct |= set((imp or {}).get(section) or {})
    out, seen = [], set()
    for key in data.get("packages") or {}:
        m = PNPM_KEY.match(str(key))
        if not m or (m["name"], m["version"]) in seen:
            continue
        seen.add((m["name"], m["version"]))
        out.append(component(m["name"], m["version"], ECO, rel, relation="direct" if m["name"] in direct else ""))
    return out


def parse(root: Path, files: list[str]) -> tuple[list[Component], list[str]]:
    out: list[Component] = []
    warnings = []
    for rel in files:
        name = PurePosixPath(rel).name
        if name not in LOCKFILES:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8-sig")
            data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
        except (OSError, ValueError, yaml.YAMLError) as e:
            warnings.append(f"{rel} could not be read, so its packages were not checked: {e}")
            continue
        if isinstance(data, dict):
            out += package_lock(data, rel) if name.endswith(".json") else pnpm_lock(data, rel)
    return out, warnings


def _claims(rel: str) -> bool:
    return name_of(rel) in LOCKFILES


plugin = Plugin(
    "npm",
    __version__,
    (Scanner("npm", (ECO,), _claims, lambda ctx, files: Found(*parse(ctx.root, files))),),
    description="npm and pnpm lockfiles (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml)",
)
