# vulnscanner-plugins

The reference scanner plugins for [vulnscanner](../VulnerabilityScanner). vulnscanner itself finds no
packages: everything it scans comes from plugins like these, loaded on demand through Python entry points.

| Plugin | Kind | Reads |
|---|---|---|
| `nuget` | repository files | `packages.lock.json` > `obj/project.assets.json` > `*.csproj`/`.fsproj`/`.vbproj` (+ `Directory.Packages.props`), `packages.config`, `*.deps.json`; `--restore` runs `dotnet restore` in a scratch copy |
| `npm` | repository files | `package-lock.json` (v1–v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v5/v6/v9) |
| `pypi` | repository files | pinned `requirements*.txt`/`*.lock`, `constraints.txt` |
| `dockerfile` | repository images | Dockerfile base images (`final` marks the stage that ships) |
| `helm-images` | repository images | Helm charts: `values.yaml` image maps, literal `image:` lines in templates, vendored dependency charts |
| `apk` | image contents | Alpine, Wolfi, Chainguard (`/lib/apk/db/installed`; purls with `origin`) |
| `dpkg` | image contents | Debian, Ubuntu (`/var/lib/dpkg/status`, distroless `status.d`) |
| `rpm` | image contents | RPM SQLite database (RHEL 9+, Rocky, Alma) |
| `dotnet` | image contents | `*.deps.json`, .NET shared runtimes |
| `node` | image contents | `node_modules/*/package.json` (also globally installed npm) |
| `python` | image contents | `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` |
| `java` | image contents | JAR/WAR/EAR: `pom.properties`, nested archives, known JARs |
| `go` | image contents | Go build info (Go 1.18+) |
| `binfp` | image contents | BusyBox and glibc by version string, in images without a package database |

## Install

```sh
python -m pip install --no-deps ../VulnerabilityScanner   # vulnscanner 0.3.x
python -m pip install --no-deps .
vulnscanner plugins                                         # lists them
```

All installed plugins are used by default. To choose, use `plugins: [nuget, npm, dpkg]` in `.vulnscanner.yaml`,
or pass `--plugin NAME` / `--no-plugin NAME`.

## Writing a plugin

A plugin is any Python distribution that registers a `vulnscanner.plugin.Plugin` object under the entry-point
group `vulnscanner.plugins`. It can live in its own repository; vulnscanner only needs it installed.

```toml
# pyproject.toml
[project]
name = "acme-vulnscanner-plugins"
dependencies = ["vulnscanner>=0.3,<0.4"]

[project.entry-points."vulnscanner.plugins"]
cargo = "acme_plugins.cargo:plugin"
```

```python
# acme_plugins/cargo.py: Cargo.lock files of a repository
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath

from vulnscanner.plugin import Found, Plugin, RepoContext, component


@dataclass(frozen=True)
class CargoLock:
    name: str = "cargo"
    ecosystems: tuple[str, ...] = ("crates.io",)  # OSV ecosystem names; used by --ecosystem

    def claims(self, rel_path: str) -> bool:  # paths relative to the repository, forward slashes
        return PurePosixPath(rel_path).name == "Cargo.lock"

    def scan(self, ctx: RepoContext, files: list[str]) -> Found:
        out = Found()
        for rel in files:
            try:
                lock = tomllib.loads(ctx.read_text(rel))
            except (OSError, ValueError) as e:
                out.warnings.append(f"{rel} could not be read, so its crates were not checked: {e}")
                continue
            for pkg in lock.get("package", []):
                if pkg.get("source"):  # not the workspace's own crates
                    out.components.append(component(pkg["name"], pkg["version"], "crates.io", rel))
        return out


plugin = Plugin("cargo", "1.0.0", (CargoLock(),), description="Rust Cargo.lock files")
```

### The three kinds

| Kind | Implements | Called with | Returns |
|---|---|---|---|
| `RepoScanner` | `name`, `ecosystems`, `claims(rel_path)`, `scan(ctx, files)` | `RepoContext`, the files it claimed | `Found(components, warnings, unchecked)` |
| `ImageSource` | `name`, `ecosystems`, `claims(rel_path)`, `images(ctx, files)` | `RepoContext`, the files it claimed | `Sources(images=[ImageRef(ref, origin, final)], warnings, unchecked, charts)` |
| `ContentReader` | `name`, `ecosystems`, `wanted(path)`, `probe`, `read(ctx)` | `ImageContext` | `Found` |

- **RepoContext** has `root`, `read_text(rel)` / `read_bytes(rel)` / `path(rel)` (all confined to the
  repository), and `options` (`all_stages`, `restore`, `platform`, `offline`). It also has `settings` (your entry
  under `pluginConfig:` in the config), `runner` (runs programs through vulnscanner's audited `proc.py`),
  `scratch_copy(rel)` (a temporary copy, for tools that write), `cancel` and `on_event`.
- **ImageContext** has `files` (image paths, without a leading slash, that any reader wanted), `probed` (what
  your `probe` kept of executables while the layers streamed), `distro` (from `/etc/os-release`) and
  `platform`.
- `wanted(path)` decides which image files are kept in memory, so keep it narrow. `probe(path, stream)` sees every
  executable over 1 KiB; return the few bytes you need (or `None`), never whole binaries.
- A `Component` needs an OSV `ecosystem` (`npm`, `NuGet`, `Debian:12`, …), or a `cpe` for programs that are
  matched in NVD. `component(name, version, ecosystem, source)` builds the purl. OS packages whose
  distribution OSV doesn't cover (empty ecosystem, no CPE) are dropped by the engine with a note.

### Rules

- **Never a silent gap.** If something can't be read, say so in `warnings`. If a target can't be checked at
  all, add an `Unchecked(target, error, hint)`. It shows under `summary.unchecked`, and `--fail-on-unchecked`
  fails on it.
- **No network and no programs of your own.** Use `ctx.runner` to run programs. Don't write files: use
  `ctx.scratch_copy()` for tools that write. `tests/test_boundaries.py` in this repository enforces this; copy it
  into yours.
- **Exceptions are caught.** If your hook raises, the engine records `plugin <name>: failed: …` as unchecked and
  carries on. Still, handle the errors you expect and turn them into warnings.
- **Version your output.** The plugin's `version` is part of vulnscanner's image cache key, so bump it whenever
  what a content reader returns changes.
- `vulnscanner.plugin` is the stable API (`API_VERSION = 1`). A plugin built for another API version is
  refused, with a hint.

## Development

```sh
python -m pip install -e ../VulnerabilityScanner -e .
python scripts/check.py --no-audit    # ruff, ruff format, mypy --strict, pytest
```

`tests/test_engine.py` drives the plugins through the real engine (entry points, a repository scan with its
Dockerfile image).
