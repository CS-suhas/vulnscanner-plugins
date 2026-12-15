"""Binary fingerprinting: well-known programs identified by the version string compiled into them, for images
without an OS package database (busybox, distroless or scratch images with copied-in libraries). Package
databases always win: in an image that has one (apk, dpkg, rpm), nothing is fingerprinted.

- BusyBox ("BusyBox v1.36.1 (…) multi-call binary"): matched in NVD by CPE busybox:busybox.
- glibc ("GNU C Library (Debian GLIBC 2.36-9+deb12u7) stable release version 2.36"): a Debian build becomes
  the Debian package libc6 (source glibc), matched against Debian's advisories, which know its backported
  fixes; an upstream build ("GNU libc") is matched in NVD by CPE gnu:glibc; another distribution's build is
  reported as unidentified (upstream versions would ignore that distribution's backports)."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from typing import IO

from vulnscanner.plugin import Component, Found, ImageContext, Plugin, make_purl

from . import __version__
from ._kit import Reader

MAX_READ = 8 << 20
CHUNK = 1 << 20
BIN_DIRS = ("bin", "sbin", "usr/bin", "usr/sbin")
PACKAGE_DBS = (
    "lib/apk/db/installed",
    "var/lib/dpkg/status",
    "var/lib/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "var/lib/rpm/Packages",
)
BUSYBOX = re.compile(rb"BusyBox v(\d+\.\d+\.\d+)")
GLIBC = re.compile(rb"GNU C Library \(([^)\n]{1,80})\) (?:stable )?release version (\d+\.\d+(?:\.\d+)?)")
DEBIAN_GLIBC = re.compile(r"^Debian GLIBC (\S+)$")
DEB_RELEASE = re.compile(r"\+deb(\d+)u\d+")
DEBIAN_BY_GLIBC = {"2.28": "10", "2.31": "11", "2.36": "12", "2.41": "13"}


def _is_libc(path: str) -> bool:
    name = posixpath.basename(path)
    return name == "libc.so.6" or (name.startswith("libc-2.") and name.endswith(".so"))


def wanted(path: str) -> bool:
    """The package databases: their presence turns fingerprinting off."""
    return path in PACKAGE_DBS or path.startswith("var/lib/dpkg/status.d/")


def probe(path: str, f: IO[bytes]) -> bytes | None:
    """The version string of BusyBox or glibc in an executable, or None."""
    if _is_libc(path):
        pattern = GLIBC
    elif posixpath.dirname(path) in BIN_DIRS:
        pattern = BUSYBOX
    else:
        return None
    if f.read(4) != b"\x7fELF":
        return None
    read, tail = 4, b""
    while read < MAX_READ and (chunk := f.read(CHUNK)):
        read += len(chunk)
        buf = tail + chunk
        if m := pattern.search(buf):
            return m[0]
        tail = buf[-200:]
    return None


def glibc(vendor: str, upstream: str, path: str) -> Component | None:
    if dm := DEBIAN_GLIBC.match(vendor):
        deb_version = dm[1]
        rel = DEB_RELEASE.search(deb_version)
        release = rel[1] if rel else DEBIAN_BY_GLIBC.get(upstream, "")
        if release:
            purl = make_purl("libc6", deb_version, f"Debian:{release}", f"debian-{release}")
            return Component(purl, "libc6", deb_version, f"Debian:{release}", sources=[path], source_package="glibc")
    if vendor.startswith("GNU libc"):
        return Component(
            f"pkg:generic/glibc@{upstream}", "glibc", upstream, "", sources=[path], cpe=cpe("gnu", "glibc", upstream)
        )
    return None


def cpe(vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def read(ctx: ImageContext) -> Found:
    out = Found()
    if any(wanted(p) for p in ctx.files):
        return out
    found = _identify(ctx.probed)
    for kind in ("busybox", "glibc"):
        hits = found.get(kind, [])
        comps = [c for _, c in hits if c is not None]
        if comps:
            out.components.append(comps[0])  # one per program (bin/sh is usually busybox again)
        elif hits:
            paths = ", ".join("/" + p for p, _ in hits[:5])
            out.warnings.append(f"{kind} could not be identified ({paths}): it was not checked")
    return out


def _identify(probed: Mapping[str, bytes]) -> dict[str, list[tuple[str, Component | None]]]:
    found: dict[str, list[tuple[str, Component | None]]] = {}
    for path in sorted(probed):
        data = probed[path]
        if m := BUSYBOX.match(data):
            v = m[1].decode()
            c = Component(
                f"pkg:generic/busybox@{v}", "busybox", v, "", sources=[path], cpe=cpe("busybox", "busybox", v)
            )
            found.setdefault("busybox", []).append((path, c))
        elif m := GLIBC.match(data):
            comp = glibc(m[1].decode(errors="replace"), m[2].decode(), path)
            found.setdefault("glibc", []).append((path, comp))
    return found


plugin = Plugin(
    "binfp",
    __version__,
    (Reader("binfp", ("busybox", "glibc", "Debian"), wanted, read, probe=probe),),
    description="BusyBox and glibc identified by their version strings, in images without a package database",
)
