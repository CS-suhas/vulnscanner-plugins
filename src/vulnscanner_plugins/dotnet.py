""".NET applications and runtimes: *.deps.json (NuGet packages and runtime packs). A shared framework folder
(…/shared/Microsoft.NETCore.App/8.0.1/) becomes its runtime pack, which is what advisories are filed under."""

from __future__ import annotations

import re
from collections.abc import Mapping

from vulnscanner.plugin import Component, Found, ImageContext, Plugin, component

from . import __version__
from ._kit import Reader, load_json_bytes

FRAMEWORK = re.compile(r"(?:^|/)shared/(Microsoft\.[A-Za-z.]+\.App)/(\d+\.\d+\.\d+[^/]*)/[^/]+\.deps\.json$")


def wanted(path: str) -> bool:
    return path.endswith(".deps.json")


def parse(files: Mapping[str, bytes], musl: bool) -> list[Component]:
    rid = "linux-musl-x64" if musl else "linux-x64"
    out = []
    for path in sorted(p for p in files if wanted(p)):
        if m := FRAMEWORK.search(path):
            out.append(component(f"{m[1]}.Runtime.{rid}", m[2], "NuGet", path))
            continue
        data = load_json_bytes(files[path])
        libs = data.get("libraries") if data else None
        for key, lib in libs.items() if isinstance(libs, dict) else []:
            name, _, version = key.partition("/")
            if isinstance(lib, dict) and lib.get("type") in ("package", "runtimepack") and version:
                out.append(component(name.removeprefix("runtimepack."), version, "NuGet", path))
    return out


def _read(ctx: ImageContext) -> Found:
    return Found(parse(ctx.files, musl=ctx.distro is not None and ctx.distro.id == "alpine"))


plugin = Plugin(
    "dotnet",
    __version__,
    (Reader("dotnet", ("NuGet",), wanted, _read),),
    description=".NET applications (*.deps.json) and shared runtimes",
)
