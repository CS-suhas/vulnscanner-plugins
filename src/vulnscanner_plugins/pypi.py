"""Pinned Python requirements: requirements*.txt and *.lock files written by pip-compile or `pip freeze`
("name==version", hashes and markers ignored). Unpinned lines are not checked; a warning says how many."""

from __future__ import annotations

import re
from pathlib import Path

from vulnscanner.plugin import Component, Found, Plugin, component

from . import __version__
from ._kit import Scanner, name_of, read_text, read_warning

PINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;\\#]+)")


def is_requirements(name: str) -> bool:
    return (name.startswith("requirements") and name.endswith((".txt", ".lock"))) or name == "constraints.txt"


def parse(root: Path, files: list[str]) -> tuple[list[Component], list[str]]:
    out: list[Component] = []
    loose: list[str] = []
    warnings: list[str] = []
    for rel in files:
        if not is_requirements(name_of(rel)):
            continue
        try:
            lines = read_text(root / rel, errors="replace").splitlines()
        except OSError as e:
            warnings.append(read_warning(rel, e))
            continue
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", "-", "--")):
                continue
            if m := PINNED.match(line):
                out.append(component(m[1], m[3], "PyPI", rel, relation="direct"))
            elif re.match(r"^[A-Za-z0-9]", line):
                loose.append(f"{rel}: {line.split()[0]}")
    if loose:
        warnings.append(
            f"{len(loose)} Python requirement(s) are not pinned (name==version) and were not checked: "
            + ", ".join(loose[:10])
        )
    return out, warnings


plugin = Plugin(
    "pypi",
    __version__,
    (Scanner("pypi", ("PyPI",), lambda rel: is_requirements(name_of(rel)), lambda ctx, f: Found(*parse(ctx.root, f))),),
    description="pinned Python requirements (requirements*.txt, requirements*.lock, constraints.txt)",
)
