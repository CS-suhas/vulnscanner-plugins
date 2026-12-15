"""npm packages installed in an image: node_modules/<name>/package.json and node_modules/@scope/<name>/."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping

from vulnscanner.plugin import Component, Found, Plugin, component

from . import __version__
from ._kit import Reader

PACKAGE = re.compile(r"(?:^|/)node_modules/(?:@[^/]+/)?[^/@]+/package\.json$")


def wanted(path: str) -> bool:
    return bool(PACKAGE.search(path))


def parse(files: Mapping[str, bytes]) -> list[Component]:
    out = []
    for path in sorted(p for p in files if wanted(p)):
        try:
            data = json.loads(files[path].decode("utf-8-sig"))
        except ValueError:
            continue
        if isinstance(data, dict) and isinstance(data.get("name"), str) and isinstance(data.get("version"), str):
            out.append(component(data["name"], data["version"], "npm", path))
    return out


plugin = Plugin(
    "node",
    __version__,
    (Reader("node", ("npm",), wanted, lambda ctx: Found(parse(ctx.files))),),
    description="npm packages installed in images (node_modules/*/package.json)",
)
