"""RPM packages from the SQLite database (/var/lib/rpm/rpmdb.sqlite, RHEL 9, Rocky, Alma, Fedora), read in
memory with sqlite3's deserialize. The older Berkeley DB and NDB formats are reported as not checked."""

from __future__ import annotations

import sqlite3
import struct
from collections.abc import Mapping

from vulnscanner.plugin import Component, Distro, Found, Plugin, make_purl

from . import __version__
from ._kit import Reader

SQLITE = ("var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite")
LEGACY = ("var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db")
NAME, VERSION, RELEASE, EPOCH = 1000, 1001, 1002, 1003
STRING_TYPES = (6, 8, 9)


def wanted(path: str) -> bool:
    return path in SQLITE or path in LEGACY


def header(blob: bytes) -> dict[int, str | int]:
    """The name/version/release/epoch tags of an RPM header blob."""
    count, size = struct.unpack(">II", blob[:8])
    data = blob[8 + 16 * count : 8 + 16 * count + size]
    out: dict[int, str | int] = {}
    for i in range(count):
        tag, kind, offset, _ = struct.unpack(">iIiI", blob[8 + 16 * i : 24 + 16 * i])
        if tag not in (NAME, VERSION, RELEASE, EPOCH):
            continue
        if kind in STRING_TYPES:
            out[tag] = data[offset : data.index(b"\0", offset)].decode(errors="replace")
        elif kind == 4:
            out[tag] = struct.unpack(">i", data[offset : offset + 4])[0]
    return out


def parse(files: Mapping[str, bytes], distro: Distro | None) -> tuple[list[Component], list[str]]:
    path = next((p for p in SQLITE if p in files), None)
    if path is None:
        legacy = [p for p in LEGACY if p in files]
        return [], [
            f"/{legacy[0]} is a Berkeley DB/NDB rpm database, which is not supported: its packages "
            "were not checked; scan a newer base image (RHEL 9+)"
        ] if legacy else []
    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(files[path])
        blobs = [row[0] for row in db.execute("SELECT blob FROM Packages")]
    except sqlite3.Error as e:
        return [], [f"/{path} could not be read ({e}): its packages were not checked"]
    finally:
        db.close()
    eco = distro.ecosystem if distro else ""
    out = []
    for blob in blobs:
        h = header(bytes(blob))
        name = str(h.get(NAME, ""))
        if not name or name == "gpg-pubkey":
            continue
        version = f"{h.get(VERSION, '')}-{h.get(RELEASE, '')}"
        if h.get(EPOCH):
            version = f"{h[EPOCH]}:{version}"
        p = make_purl(name, version, eco or (distro.id if distro else "rpm"), distro.purl_distro if distro else "")
        out.append(Component(p, name, version, eco, sources=[path]))
    return out, []


plugin = Plugin(
    "rpm",
    __version__,
    (
        Reader(
            "rpm",
            ("Rocky Linux", "AlmaLinux", "Red Hat", "openSUSE", "SUSE"),
            wanted,
            lambda ctx: Found(*parse(ctx.files, ctx.distro)),
        ),
    ),
    description="RPM packages (SQLite rpmdb)",
)
