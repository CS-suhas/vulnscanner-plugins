"""Alpine, Wolfi and Chainguard packages: /lib/apk/db/installed. OSV files advisories by origin package."""

from __future__ import annotations

from collections.abc import Mapping

from vulnscanner.plugin import Component, Distro, Found, Plugin, make_purl

from . import __version__
from ._kit import Reader

PATH = "lib/apk/db/installed"


def wanted(path: str) -> bool:
    return path == PATH


def parse(files: Mapping[str, bytes], distro: Distro | None) -> list[Component]:
    if PATH not in files or distro is None:
        return []
    out = []
    for block in files[PATH].decode(errors="replace").split("\n\n"):
        f = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
        if f.get("P") and f.get("V"):
            c = Component(
                make_purl(f["P"], f["V"], distro.ecosystem or "Alpine", distro.purl_distro, {"origin": f.get("o", "")}),
                f["P"],
                f["V"],
                distro.ecosystem,
                sources=[PATH],
                source_package=f.get("o", ""),
            )
            out.append(c)
    return out


plugin = Plugin(
    "apk",
    __version__,
    (Reader("apk", ("Alpine", "Wolfi", "Chainguard"), wanted, lambda ctx: Found(parse(ctx.files, ctx.distro))),),
    description="Alpine, Wolfi and Chainguard packages (/lib/apk/db/installed)",
)
