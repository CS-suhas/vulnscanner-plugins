"""Debian and Ubuntu packages: /var/lib/dpkg/status, and status.d/ of distroless images. OSV files advisories
by source package."""

from __future__ import annotations

from collections.abc import Mapping

from vulnscanner.plugin import Component, Distro, Found, Plugin, make_purl

from . import __version__
from ._kit import Reader

STATUS, STATUS_D = "var/lib/dpkg/status", "var/lib/dpkg/status.d/"


def wanted(path: str) -> bool:
    return path == STATUS or (path.startswith(STATUS_D) and not path.endswith(".md5sums"))


def paragraphs(text: str) -> list[dict[str, str]]:
    out = []
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        key = ""
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and key:
                continue  # continuation lines (descriptions) are not needed
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if fields:
            out.append(fields)
    return out


def parse(files: Mapping[str, bytes], distro: Distro | None) -> list[Component]:
    out = []
    for path in sorted(p for p in files if wanted(p)):
        for f in paragraphs(files[path].decode(errors="replace")):
            if not f.get("Package") or not f.get("Version") or "installed" not in f.get("Status", "installed"):
                continue
            eco = distro.ecosystem if distro else ""
            source = f.get("Source", "").split(" ")[0]
            p = make_purl(f["Package"], f["Version"], eco or "Debian", distro.purl_distro if distro else "")
            out.append(Component(p, f["Package"], f["Version"], eco, sources=[path], source_package=source))
    return out


plugin = Plugin(
    "dpkg",
    __version__,
    (Reader("dpkg", ("Debian", "Ubuntu"), wanted, lambda ctx: Found(parse(ctx.files, ctx.distro))),),
    description="Debian and Ubuntu packages (dpkg status, distroless status.d)",
)
