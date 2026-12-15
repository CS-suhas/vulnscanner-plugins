"""Python packages installed in an image: *.dist-info/METADATA and *.egg-info/PKG-INFO."""

from __future__ import annotations

from collections.abc import Mapping

from vulnscanner.plugin import Component, Found, Plugin, component

from . import __version__
from ._kit import Reader


def wanted(path: str) -> bool:
    return path.endswith((".dist-info/METADATA", ".egg-info/PKG-INFO"))


def parse(files: Mapping[str, bytes]) -> list[Component]:
    out = []
    for path in sorted(p for p in files if wanted(p)):
        head: dict[str, str] = {}
        for line in files[path].decode(errors="replace").splitlines():
            if not line.strip():
                break
            k, sep, v = line.partition(":")
            if sep and k not in head:
                head[k] = v.strip()
        if head.get("Name") and head.get("Version"):
            out.append(component(head["Name"], head["Version"], "PyPI", path))
    return out


plugin = Plugin(
    "python",
    __version__,
    (Reader("python", ("PyPI",), wanted, lambda ctx: Found(parse(ctx.files))),),
    description="Python packages installed in images (dist-info, egg-info)",
)
