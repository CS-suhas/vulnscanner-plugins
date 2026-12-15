"""Base images of Dockerfiles: FROM lines with ARG defaults substituted. Stages built FROM an earlier stage
and FROM scratch are not images; references that still contain variables are reported as warnings."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from vulnscanner.plugin import ImageRef, Plugin, RepoContext, Sources

from . import __version__
from ._kit import Source, name_of

VAR = re.compile(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)")


@dataclass
class BaseImage:
    ref: str
    origin: str  # "path/Dockerfile:3"
    final: bool  # the last stage's base (what ships), as opposed to a build stage


def _subst(s: str, args: dict[str, str]) -> str:
    """Replaces $X and ${X:-default} with ARG values; unknown variables without a default stay."""
    return VAR.sub(lambda m: args.get(m[1] or m[3]) or m[2] or m[0], s)


def _lines(text: str) -> list[tuple[int, str]]:
    """Logical lines (continuations joined) with their first line number; comments dropped."""
    out, buf, start = [], "", 0
    for i, line in enumerate(text.splitlines(), 1):
        if not buf and line.lstrip().startswith("#"):
            continue
        if not buf:
            start = i
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    return out


def parse(root: Path, rel: str) -> tuple[list[BaseImage], list[str]]:
    try:
        text = (root / rel).read_text(encoding="utf-8-sig")
    except OSError as e:
        return [], [f"{rel} could not be read: {e}"]
    args: dict[str, str] = {}
    stages: dict[str, str] = {}  # stage name -> the image it is built on ("" for scratch)
    images: list[BaseImage] = []
    warnings = []
    seen_from = False
    last = ""
    for lineno, line in _lines(text):
        words = line.split()
        if not words:
            continue
        cmd = words[0].upper()
        if cmd == "ARG" and not seen_from and len(words) > 1:
            k, _, v = words[1].partition("=")
            args[k] = _subst(v.strip("\"'"), args)
        elif cmd == "FROM":
            seen_from = True
            rest = [w for w in words[1:] if not w.startswith("--")]
            if not rest:
                continue
            ref = _subst(rest[0], args)
            alias = rest[2].lower() if len(rest) >= 3 and rest[1].upper() == "AS" else ""
            internal = ref.lower() in stages or ref == "scratch"
            last = stages.get(ref.lower(), "") if internal else ref
            if alias:
                stages[alias] = last
            if internal:
                continue
            if "$" in ref:
                warnings.append(f"{rel}:{lineno}: base image {ref} uses a variable without a default; not scanned")
                continue
            images.append(BaseImage(ref, f"{rel}:{lineno}", final=False))
    for im in images:
        im.final = im.ref == last
    return images, warnings


def is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def _images(ctx: RepoContext, files: list[str]) -> Sources:
    out = Sources()
    for rel in files:
        bases, warnings = parse(ctx.root, rel)
        out.warnings += warnings
        out.images += [ImageRef(b.ref, b.origin, b.final) for b in bases]
    return out


plugin = Plugin(
    "dockerfile",
    __version__,
    (Source("dockerfile", ("docker",), lambda rel: is_dockerfile(name_of(rel)), _images),),
    description="base images of Dockerfiles (FROM lines, ARG defaults substituted)",
)
