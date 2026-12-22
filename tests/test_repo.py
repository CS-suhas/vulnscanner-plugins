import json
from pathlib import Path

import pytest
from vulnscanner.plugin import Options, RepoContext
from vulnscanner.proc import Completed
from vulnscanner.repo import discover

from conftest import FakeRunner
from vulnscanner_plugins import dockerfile, npm, nuget, pypi

SCANNERS = [p for m in (dockerfile, npm, nuget, pypi) for p in m.plugin.provides]


def walk(root: Path) -> list[str]:
    return discover.walk(root, lambda rel: any(s.claims(rel) for s in SCANNERS))


def write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def test_claims(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "a/package-lock.json": "{}",
            "src/App/App.csproj": "",
            "src/App/obj/project.assets.json": "{}",
            "src/F/F.fsproj": "",
            "Dockerfile": "",
            "deploy/api.Dockerfile": "",
            "requirements-dev.txt": "",
            "constraints.txt": "",
            "README.md": "",
        },
    )
    assert walk(tmp_path) == [
        "Dockerfile",
        "a/package-lock.json",
        "constraints.txt",
        "deploy/api.Dockerfile",
        "requirements-dev.txt",
        "src/App/App.csproj",
        "src/App/obj/project.assets.json",
        "src/F/F.fsproj",
    ]


CSPROJ = """<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="[12.0.1, )" />
<PackageReference Include="Serilog"><Version>2.*</Version></PackageReference>
<PackageReference Include="Dapper" />
<PackageReference Include="Prop" Version="$(PropVersion)" />
</ItemGroup></Project>"""
PROPS = '<Project><ItemGroup><PackageVersion Include="Dapper" Version="2.1.0" /></ItemGroup></Project>'


def names(comps: list) -> set[tuple[str, str, str]]:
    return {(c.name, c.version, c.relation) for c in comps}


def test_nuget_manifest_with_central_versions(tmp_path: Path) -> None:
    write(tmp_path, {"Directory.Packages.props": PROPS, "src/A/A.csproj": CSPROJ})
    comps, warnings = nuget.parse(tmp_path, walk(tmp_path))
    assert names(comps) == {
        ("Newtonsoft.Json", "12.0.1", "direct"),
        ("Serilog", "2.0.0", "direct"),
        ("Dapper", "2.1.0", "direct"),
    }
    assert not any(c.resolved for c in comps)
    assert "src/A" in warnings[0] and "dotnet restore" in warnings[0]


def test_nuget_prefers_lock_then_assets(tmp_path: Path) -> None:
    lock = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Dapper": {"type": "Direct", "resolved": "2.1.35"},
                "System.Memory": {"type": "Transitive", "resolved": "4.5.5"},
                "Other.Project": {"type": "Project"},
            }
        },
    }
    assets = {
        "libraries": {
            "Serilog/3.1.1": {"type": "package"},
            "Lib/1.0.0": {"type": "project"},
            "Serilog.Sinks/5.0.0": {"type": "package"},
        },
        "project": {"frameworks": {"net8.0": {"dependencies": {"Serilog": {}}}}},
    }
    write(
        tmp_path,
        {
            "A/A.csproj": CSPROJ,
            "A/packages.lock.json": json.dumps(lock),
            "A/obj/project.assets.json": json.dumps(assets),
            "B/B.csproj": CSPROJ,
            "B/obj/project.assets.json": json.dumps(assets),
            "C/packages.config": '<packages><package id="jQuery" version="3.4.1" /></packages>',
        },
    )
    comps, warnings = nuget.parse(tmp_path, walk(tmp_path))
    by_src = {(c.name, c.version, c.relation, c.sources[0]) for c in comps}
    assert by_src == {
        ("Dapper", "2.1.35", "direct", "A/packages.lock.json"),
        ("System.Memory", "4.5.5", "transitive", "A/packages.lock.json"),
        ("Serilog", "3.1.1", "direct", "B/obj/project.assets.json"),
        ("Serilog.Sinks", "5.0.0", "transitive", "B/obj/project.assets.json"),
        ("jQuery", "3.4.1", "direct", "C/packages.config"),
    }
    assert warnings == []
    assert comps[0].purl.startswith("pkg:nuget/")


def test_npm_lock_v3_and_v1(tmp_path: Path) -> None:
    v3 = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}, "devDependencies": {"@types/node": "*"}},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/@types/node": {"version": "20.1.0", "dev": True},
            "node_modules/a/node_modules/lodash": {"version": "3.0.0"},
            "node_modules/local": {"link": True, "resolved": "packages/local"},
        },
    }
    v1 = {
        "lockfileVersion": 1,
        "dependencies": {
            "minimist": {"version": "1.2.0", "dependencies": {"x": {"version": "0.1.0"}}},
            "own": {"version": "file:../own"},
        },
    }
    write(tmp_path, {"web/package-lock.json": json.dumps(v3), "old/package-lock.json": json.dumps(v1)})
    comps, _ = npm.parse(tmp_path, walk(tmp_path))
    assert names(comps) == {
        ("lodash", "4.17.20", "direct"),
        ("@types/node", "20.1.0", "direct"),
        ("lodash", "3.0.0", "transitive"),
        ("minimist", "1.2.0", "direct"),
        ("x", "0.1.0", ""),
    }
    assert any(c.purl == "pkg:npm/%40types/node@20.1.0" for c in comps)


@pytest.mark.parametrize(
    "keys",
    [
        ["/lodash@4.17.21", "/@babel/core@7.0.0(supports-color@8.0.0)"],  # v6
        ["lodash@4.17.21", "@babel/core@7.0.0(supports-color@8.0.0)"],  # v9
        ["/lodash/4.17.21", "/@babel/core/7.0.0_supports-color@8.0.0"],  # v5
    ],
)
def test_pnpm_lock_versions(tmp_path: Path, keys: list[str]) -> None:
    lock = "importers:\n  .:\n    dependencies:\n      lodash: {version: 4.17.21}\npackages:\n" + "".join(
        f"  '{k}': {{}}\n" for k in keys
    )
    write(tmp_path, {"pnpm-lock.yaml": lock})
    comps, _ = npm.parse(tmp_path, ["pnpm-lock.yaml"])
    assert names(comps) == {("lodash", "4.17.21", "direct"), ("@babel/core", "7.0.0", "")}


def test_npm_unreadable_lock_is_a_warning(tmp_path: Path) -> None:
    write(tmp_path, {"package-lock.json": "{broken"})
    comps, warnings = npm.parse(tmp_path, ["package-lock.json"])
    assert comps == [] and "not checked" in warnings[0]


DOCKERFILE = """ARG BASE=mcr.microsoft.com/dotnet/aspnet
ARG TAG
# comment
FROM ${BASE}:8.0 AS base
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:8.0 AS build
RUN dotnet publish \\
    -c Release
FROM node:${NODE:-20}-alpine AS web
FROM scratch AS empty
FROM build AS publish
FROM img:${TAG}
FROM base AS final
COPY --from=publish /app .
"""


def test_dockerfile_base_images(tmp_path: Path) -> None:
    write(tmp_path, {"Dockerfile": DOCKERFILE})
    images, warnings = dockerfile.parse(tmp_path, "Dockerfile")
    assert [(i.ref, i.origin, i.final) for i in images] == [
        ("mcr.microsoft.com/dotnet/aspnet:8.0", "Dockerfile:4", True),
        ("mcr.microsoft.com/dotnet/sdk:8.0", "Dockerfile:5", False),
        ("node:20-alpine", "Dockerfile:8", False),
    ]
    assert "Dockerfile:11" in warnings[0]


def test_nuget_normalize_version() -> None:
    assert [nuget.normalize_version(v) for v in ["[1.2.3]", "(1.0,2.0]", "1.*", "1.2.3"]] == [
        "1.2.3",
        "1.0",
        "1.0.0",
        "1.2.3",
    ]


def test_pypi_requirements(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "requirements.lock": "pyyaml==6.0.2 \\\n    --hash=sha256:abc\n"
            "requests[socks]==2.31.0 ; python_version>'3'\n# comment\n-c other.txt\nflask>=2\n",
            "docs/requirements-dev.txt": "Sphinx===7.0.0\n",
        },
    )
    comps, warnings = pypi.parse(tmp_path, walk(tmp_path))
    assert {(c.name, c.version, c.purl) for c in comps} == {
        ("pyyaml", "6.0.2", "pkg:pypi/pyyaml@6.0.2"),
        ("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
        ("Sphinx", "7.0.0", "pkg:pypi/sphinx@7.0.0"),
    }
    assert "flask>=2" in warnings[0]


def test_npm_shrinkwrap(tmp_path: Path) -> None:
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}}
    write(tmp_path, {"npm-shrinkwrap.json": json.dumps(lock)})
    assert walk(tmp_path) == ["npm-shrinkwrap.json"]
    comps, _ = npm.parse(tmp_path, ["npm-shrinkwrap.json"])
    assert names(comps) == {("a", "1.0.0", "transitive")}


def test_nuget_repo_deps_json_skips_own_projects(tmp_path: Path) -> None:
    deps = {
        "libraries": {
            "App/1.0.0": {"type": "project"},
            "Newtonsoft.Json/12.0.1": {"type": "package"},
            "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.1": {"type": "runtimepack"},
        }
    }
    write(tmp_path, {"publish/App.deps.json": json.dumps(deps), "broken.deps.json": "{"})
    comps, warnings = nuget.parse(tmp_path, walk(tmp_path))
    assert {(c.name, c.version) for c in comps} == {
        ("Newtonsoft.Json", "12.0.1"),
        ("Microsoft.NETCore.App.Runtime.linux-x64", "8.0.1"),
    }
    assert warnings == []


def test_nuget_restore_in_a_scratch_copy(tmp_path: Path) -> None:

    assets = {"libraries": {"Serilog/3.1.1": {"type": "package"}}, "project": {"frameworks": {}}}

    def dotnet(argv: list[str], _: bytes | None) -> Completed:
        project = Path(argv[2])
        (project.parent / "obj").mkdir()
        (project.parent / "obj" / "project.assets.json").write_text(json.dumps(assets))
        return Completed(0, b"", "")

    write(tmp_path, {"src/A/A.csproj": CSPROJ, "src/B/B.csproj": CSPROJ, "src/B/packages.lock.json": "{}"})
    runner = FakeRunner({"dotnet": dotnet})
    ctx = RepoContext(tmp_path, Options(restore=True), runner=runner)
    found = nuget.scan(ctx, ["src/A/A.csproj", "src/B/B.csproj", "src/B/packages.lock.json"])
    assert [(c.name, c.sources) for c in found.components] == [("Serilog", ["src/A/A.csproj (restored)"])]
    assert found.warnings == [] and [c[:2] for c in runner.calls] == [["dotnet", "restore"]]
    assert not (tmp_path / "src/A/obj").exists()  # the repository is never written

    missing = nuget.scan(RepoContext(tmp_path, Options(restore=True), runner=FakeRunner()), ["src/A/A.csproj"])
    assert "dotnet not found" in missing.warnings[-1] and missing.components[0].resolved is False
    offline = nuget.scan(RepoContext(tmp_path, Options(restore=True, offline=True), runner=runner), ["src/A/A.csproj"])
    assert len(runner.calls) == 1 and "dotnet restore" in offline.warnings[0]


def test_nuget_restore_failure_sanitizes_diagnostics(tmp_path: Path) -> None:
    def failing_dotnet(argv: list[str], _: bytes | None) -> Completed:
        project = Path(argv[2])
        msg = (
            f"\x1b[31merror NU1301\x1b[0m: Failed restoring {project} from "
            "https://alice:s3cr3t@pkgs.example.com/v3/index.json using /tmp/NuGetScratch/cache\t\x07"
        )
        return Completed(1, b"", msg)

    write(tmp_path, {"src/A/A.csproj": CSPROJ})
    runner = FakeRunner({"dotnet": failing_dotnet})
    ctx = RepoContext(tmp_path, Options(restore=True), runner=runner)
    found = nuget.scan(ctx, ["src/A/A.csproj"])
    restore_warnings = [w for w in found.warnings if w.startswith("--restore:")]
    assert len(restore_warnings) == 1
    warning = restore_warnings[0]
    assert "alice" not in warning and "s3cr3t" not in warning
    assert "https://***@pkgs.example.com/v3/index.json" in warning
    assert "<scratch>" in warning
    assert "/tmp/NuGetScratch" not in warning and "<temp>" in warning
    assert "\x1b" not in warning and "\x07" not in warning and "\t" not in warning
