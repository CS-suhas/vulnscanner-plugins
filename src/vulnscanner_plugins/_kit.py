"""Small adapters that turn plain functions into the scanner kinds of vulnscanner.plugin: most scanners here
are a `wanted`/`claims` predicate and a parse function."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from vulnscanner.plugin import Found, ImageContext, Probe, RepoContext, Sources


def name_of(rel: str) -> str:
    return PurePosixPath(rel).name


def read_text(path: Path, *, errors: str = "strict") -> str:
    return path.read_text(encoding="utf-8-sig", errors=errors)


def read_warning(rel: str, error: Exception, what: str = "packages") -> str:
    return f"{rel} could not be read, so its {what} were not checked: {error}"


def load_json_bytes(raw: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_json_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(read_text(path))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_structured(path: Path, *, rel: str, warnings: list[str], what: str = "packages") -> dict[str, Any] | None:
    try:
        text = read_text(path)
        data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError) as e:
        warnings.append(read_warning(rel, e, what))
        return None
    return data if isinstance(data, dict) else None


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
