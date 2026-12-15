import io

from vulnscanner.plugin import Found, ImageContext

from vulnscanner_plugins import binfp

ELF = b"\x7fELF" + b"\0" * 2000


def probe(path: str, data: bytes) -> bytes | None:
    return binfp.probe(path, io.BytesIO(data))


def test_probe_finds_version_strings() -> None:
    bb = ELF + b"BusyBox v1.36.1 (2023-05-18 22:34:17 UTC) multi-call binary." + b"\0" * (3 << 20)
    assert probe("bin/[", bb) == b"BusyBox v1.36.1"
    assert probe("opt/app/tool", bb) is None  # only programs in bin folders are searched
    assert probe("bin/sh", b"#!/bin/sh\necho BusyBox v1.0.0") is None  # not an executable
    libc = ELF + b"GNU C Library (Debian GLIBC 2.36-9+deb12u7) stable release version 2.36.\n"
    assert probe("lib/x86_64-linux-gnu/libc.so.6", libc) == libc[len(ELF) :].rstrip(b".\n")
    # a version string split across read chunks is still found
    split = ELF + b"\0" * ((1 << 20) - len(ELF) - 5) + b"BusyBox v1.37.0 x"
    assert probe("usr/bin/busybox", split) == b"BusyBox v1.37.0"


def read(probed: dict[str, bytes], files: dict[str, bytes] | None = None) -> Found:
    return binfp.read(ImageContext(files or {}, probed))


def test_busybox_and_debian_glibc() -> None:
    out = read(
        {
            "bin/[": b"BusyBox v1.36.1",
            "bin/sh": b"BusyBox v1.36.1",
            "lib/libc.so.6": b"GNU C Library (Debian GLIBC 2.41-12+deb13u2) stable release version 2.41",
        }
    )
    assert [(c.name, c.version, c.ecosystem, c.cpe, c.source_package) for c in out.components] == [
        ("busybox", "1.36.1", "", "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*", ""),
        ("libc6", "2.41-12+deb13u2", "Debian:13", "", "glibc"),
    ]
    assert out.components[1].purl == "pkg:deb/debian/libc6@2.41-12%2Bdeb13u2?distro=debian-13"


def test_glibc_variants() -> None:
    no_suffix = read({"lib/libc.so.6": b"GNU C Library (Debian GLIBC 2.36-9) stable release version 2.36"})
    assert no_suffix.components[0].ecosystem == "Debian:12"
    upstream = read({"lib64/libc.so.6": b"GNU C Library (GNU libc) stable release version 2.41"})
    assert upstream.components[0].cpe == "cpe:2.3:a:gnu:glibc:2.41:*:*:*:*:*:*:*"
    ubuntu = read({"lib/libc.so.6": b"GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) stable release version 2.39"})
    assert not ubuntu.components and "glibc could not be identified (/lib/libc.so.6)" in ubuntu.warnings[0]


def test_package_database_turns_it_off() -> None:
    out = read({"bin/[": b"BusyBox v1.36.1"}, {"lib/apk/db/installed": b"P:busybox\nV:1.36.1-r0\n"})
    assert out.components == [] and out.warnings == []
