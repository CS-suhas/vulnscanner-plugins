"""Shared fakes: an OSV server in memory and a program runner that answers from a table."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from vulnscanner.cache import Cache
from vulnscanner.errors import ToolMissing
from vulnscanner.net import Http
from vulnscanner.proc import Completed, Runner


def advisory(vid: str, eco: str, name: str, fixed: str = "", **extra: Any) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    return {
        "id": vid,
        "summary": f"{vid} summary",
        "affected": [
            {"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
        ],
        **extra,
    }


class FakeOsv(Http):
    """Answers /v1/querybatch from `vulnerable` ((ecosystem, name, version) -> advisory ids) and
    /v1/vulns/{id} from `advisories`; anything else is a 404."""

    def __init__(self) -> None:
        super().__init__(retries=0)
        self.vulnerable: dict[tuple[str, str, str], list[str]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str]] = []

    def add(self, adv: dict[str, Any], version: str) -> None:
        pkg = adv["affected"][0]["package"]
        self.vulnerable.setdefault((pkg["ecosystem"], pkg["name"], version), []).append(adv["id"])
        self.advisories[adv["id"]] = adv

    def send(self, method: str, url: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, bytes]:
        self.requests.append((method, url))
        if url.endswith("/querybatch"):
            queries = json.loads(body or b"{}")["queries"]
            results = []
            for q in queries:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                results.append({"vulns": [{"id": i} for i in self.vulnerable.get(key, [])]})
            return 200, json.dumps({"results": results}).encode()
        vid = url.rsplit("/", 1)[-1]
        if vid in self.advisories:
            return 200, json.dumps(self.advisories[vid]).encode()
        return 404, b'{"message": "not found"}'


Handler = Callable[[list[str], bytes | None], Completed]


class FakeRunner(Runner):
    """Runs nothing: `handlers` maps a program name to a function of (argv, stdin)."""

    def __init__(self, handlers: dict[str, Handler] | None = None) -> None:
        self.handlers = handlers or {}
        self.calls: list[list[str]] = []

    def which(self, tool: str) -> str | None:
        return tool if tool in self.handlers else None

    def run(
        self,
        argv: list[str],
        *,
        cancel: Any = None,
        timeout: float = 600.0,
        stdin: bytes | None = None,
        cwd: str | None = None,
    ) -> Completed:
        self.calls.append(argv)
        if argv[0] not in self.handlers:
            raise ToolMissing(argv[0], f"install {argv[0]}")
        return self.handlers[argv[0]](argv, stdin)


@pytest.fixture
def osv() -> FakeOsv:
    return FakeOsv()


@pytest.fixture
def cache() -> Cache:
    return Cache(None)
