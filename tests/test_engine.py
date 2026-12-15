"""The reference plugins driven by the real engine: entry points, a repository scan and an image scan."""

import json
import shutil
from importlib import metadata
from pathlib import Path

from vulnscanner import Scanner
from vulnscanner.cache import Cache
from vulnscanner.plugin import Plugin
from vulnscanner.proc import Completed

import imagekit as ik
import vulnscanner_plugins
from conftest import FakeOsv, FakeRunner, advisory
from test_contents import debian_layers

NAMES = {
    "apk",
    "binfp",
    "helm-images",
    "dockerfile",
    "dotnet",
    "dpkg",
    "go",
    "java",
    "node",
    "npm",
    "nuget",
    "pypi",
    "python",
    "rpm",
}


def test_entry_points_load_plugins() -> None:
    eps = {ep.name: ep for ep in metadata.entry_points(group="vulnscanner.plugins")}
    assert set(eps) >= NAMES
    for name in NAMES:
        plugin = eps[name].load()
        assert isinstance(plugin, Plugin) and plugin.name == name
        assert plugin.version == vulnscanner_plugins.__version__ and plugin.provides


def skopeo(tmp_path: Path) -> FakeRunner:
    src = ik.oci_layout(tmp_path / "src", debian_layers())
    seen: dict[str, str] = {}

    def handler(argv: list[str], _: bytes | None) -> Completed:
        if argv[1:3] == ["inspect", "--raw"]:
            return Completed(0, b'{"config": {"mediaType": "x"}}', "")
        if argv[1] == "copy":
            shutil.copytree(src, Path(seen["cwd"]) / "layout")
            return Completed(0, b"", "")
        return Completed(1, b"", "unexpected")

    runner = FakeRunner({"skopeo": handler})
    orig = runner.run

    def run(argv: list[str], **kw: object) -> Completed:
        seen["cwd"] = str(kw.get("cwd"))
        return orig(argv, **kw)  # type: ignore[arg-type]

    runner.run = run  # type: ignore[method-assign]
    return runner


def test_repository_and_its_images(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    lock = {"packages": {"": {"dependencies": {"lodash": "^4"}}, "node_modules/lodash": {"version": "4.17.20"}}}
    (repo / "package-lock.json").write_text(json.dumps(lock))
    (repo / "Dockerfile").write_text("FROM registry.test/app:1\n")
    osv = FakeOsv()
    osv.add(advisory("GHSA-lodash", "npm", "lodash", "4.17.21"), "4.17.20")
    osv.add(advisory("DEBIAN-CVE-2024-1", "Debian:12", "openssl", "3.0.13-1"), "3.0.11-1~deb12u2")
    res = Scanner(http=osv, runner=skopeo(tmp_path), cache=Cache(None)).scan_repository(repo)
    assert {(f.component.name, f.vulnerability.id) for f in res.findings} == {
        ("lodash", "GHSA-lodash"),
        ("libssl3", "DEBIAN-CVE-2024-1"),
    }
    assert res.images[0].origins == ["Dockerfile:1"] and res.images[0].packages == 3
    assert {p.name for p in res.plugins} >= NAMES
