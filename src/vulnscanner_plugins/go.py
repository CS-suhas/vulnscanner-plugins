"""Go programs: the build information Go 1.18+ embeds in every binary (module path and version of each
dependency, and the Go version: the standard library). Read with the standard library only. While a layer
is streamed, probe() keeps the bytes from the build-info marker on; parse() decodes them."""

from __future__ import annotations

from collections.abc import Mapping
from typing import IO

from vulnscanner.plugin import Component, Found, Plugin, component

from . import __version__
from ._kit import Reader

MAGIC = b"\xff Go buildinf:"
CHUNK = 1 << 20
KEEP = 256 << 10  # build info is a few KiB; module lists of large programs stay well under this


def probe(path: str, f: IO[bytes]) -> bytes | None:
    """Returns the build-info blob of an ELF executable, or None."""
    head = f.read(4)
    if head != b"\x7fELF":
        return None
    tail = b""
    while chunk := f.read(CHUNK):
        buf = tail + chunk
        i = buf.find(MAGIC)
        if i >= 0:
            blob = buf[i:]
            while len(blob) < KEEP and (more := f.read(KEEP - len(blob))):
                blob += more
            return blob[:KEEP]
        tail = buf[-len(MAGIC) :]
    return None


def _varint(b: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while i < len(b):
        n |= (b[i] & 0x7F) << shift
        i += 1
        if b[i - 1] < 0x80:
            return n, i
        shift += 7
    raise ValueError("truncated varint")


def build_info(blob: bytes) -> tuple[str, str] | None:
    """(Go version, module info) of a build-info blob; None for the pre-1.18 pointer format."""
    if not blob.startswith(MAGIC) or len(blob) < 32 or not blob[15] & 2:
        return None
    n, i = _varint(blob, 32)
    version = blob[i : i + n].decode(errors="replace")
    n, i = _varint(blob, i + n)
    mod = blob[i : i + n]
    if len(mod) >= 33 and mod[-17] == ord("\n"):
        mod = mod[16:-16]
    return version, mod.decode(errors="replace")


def parse(files: Mapping[str, bytes]) -> tuple[list[Component], list[str]]:
    out, old = [], []
    for path in sorted(p for p, b in files.items() if b.startswith(MAGIC)):
        try:
            info = build_info(files[path])
        except ValueError:
            info = None
        if info is None:
            old.append("/" + path)
            continue
        version, mod = info
        go = version.removeprefix("go").split(" ")[0].split("-")[0]
        if go:
            out.append(component("stdlib", go, "Go", path))
        deps: list[tuple[str, str]] = []
        for line in mod.splitlines():
            parts = line.split("\t")
            if parts[0] in ("mod", "dep") and len(parts) >= 3:
                deps.append((parts[1], parts[2]))
            elif parts[0] == "=>" and len(parts) >= 3 and deps:
                deps[-1] = (parts[1], parts[2])  # replaced module
        out += [component(m, v[1:], "Go", path) for m, v in deps if v.startswith("v")]  # OSV: no "v"
    notes = [f"Go program(s) built before Go 1.18 couldn't be identified and were not checked: {', '.join(old)}"]
    return out, notes if old else []


plugin = Plugin(
    "go",
    __version__,
    (Reader("go", ("Go",), lambda _: False, lambda ctx: Found(*parse(ctx.probed)), probe=probe),),
    description="Go programs (embedded build info, Go 1.18+)",
)
