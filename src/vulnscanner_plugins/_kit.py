"""Small adapters that turn plain functions into the scanner kinds of vulnscanner.plugin: most scanners here
are a `wanted`/`claims` predicate and a parse function."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from vulnscanner.plugin import Found, ImageContext, Probe, RepoContext, Sources


def name_of(rel: str) -> str:
    return PurePosixPath(rel).name


@dataclass(frozen=True)
class Reader:
    """A ContentReader."""

    name: str
    ecosystems: tuple[str, ...]
    want: Callable[[str], bool]
    parse: Callable[[ImageContext], Found]
    probe: Probe | None = None

    def wanted(self, path: str) -> bool:
        return self.want(path)

    def read(self, ctx: ImageContext) -> Found:
        return self.parse(ctx)


@dataclass(frozen=True)
class Scanner:
    """A RepoScanner."""

    name: str
    ecosystems: tuple[str, ...]
    claim: Callable[[str], bool]
    parse: Callable[[RepoContext, list[str]], Found]

    def claims(self, rel_path: str) -> bool:
        return self.claim(rel_path)

    def scan(self, ctx: RepoContext, files: list[str]) -> Found:
        return self.parse(ctx, files)


@dataclass(frozen=True)
class Source:
    """An ImageSource."""

    name: str
    ecosystems: tuple[str, ...]
    claim: Callable[[str], bool]
    find: Callable[[RepoContext, list[str]], Sources]

    def claims(self, rel_path: str) -> bool:
        return self.claim(rel_path)

    def images(self, ctx: RepoContext, files: list[str]) -> Sources:
        return self.find(ctx, files)
