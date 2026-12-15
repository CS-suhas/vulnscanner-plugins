"""Images that Helm charts in a repository deploy, for `vulnscanner scan`: image maps and "repo:tag" strings in
values.yaml (with the values of vendored dependency charts, folders and charts/*.tgz, and the parent's section
and globals over them), and literal `image:` lines in templates. Nothing is rendered: `vulnscanner stack`
renders a chart with the deployment's values.

An image without a tag is not scanned and is reported as unchecked: the chart's appVersion is never taken as
the tag (it is often a placeholder that was never published), and "latest" is not what is deployed."""

from __future__ import annotations

import posixpath
import re
import tarfile
from pathlib import Path

import yaml
from vulnscanner.plugin import (
    ChartInfo,
    ImageRef,
    Plugin,
    RepoContext,
    ScanError,
    Sources,
    Unchecked,
    load_chart,
    tag_hint,
    values_images,
)

from . import __version__
from ._kit import Source, name_of

TEMPLATE_IMAGE = re.compile(r"""^\s*-?\s*image:\s*["']?([^\s"'{}$#]+)["']?\s*(?:#.*)?$""")
TAGGED = re.compile(r"(@sha256:[a-f0-9]{64}|:[\w][\w.-]{0,127})$")
TEMPLATE_EXTS = (".yaml", ".yml", ".tpl")


def top_level(chart_dirs: list[str]) -> list[str]:
    """Chart folders that are not a dependency chart vendored in another one (under its charts/)."""
    dirs = set(chart_dirs)
    return sorted(d for d in dirs if not any(d.startswith(f"{o}/charts/" if o else "charts/") for o in dirs - {d}))


def _label(rel_dir: str) -> str:
    return f"{rel_dir}/" if rel_dir else ""


def template_images(chart_dir: Path, label: str) -> list[tuple[str, str]]:
    """(ref, origin) of literal image: lines in the chart's templates (templated ones are in the values)."""
    out = []
    templates = chart_dir / "templates"
    for p in sorted(templates.rglob("*")) if templates.is_dir() else []:
        if not p.is_file() or not p.name.endswith(TEMPLATE_EXTS):
            continue
        try:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        rel = f"{label}templates/{p.relative_to(templates).as_posix()}"
        for i, line in enumerate(text.splitlines(), 1):
            if m := TEMPLATE_IMAGE.match(line):
                out.append((m[1], f"{rel}:{i}"))
    return out


def _chart(ctx: RepoContext, rel_dir: str, out: Sources) -> None:
    label = _label(rel_dir)
    try:
        chart = load_chart(ctx.path(rel_dir or "."))
        found = values_images(chart, None, label)
    except (ScanError, OSError, ValueError, tarfile.TarError, yaml.YAMLError) as e:
        out.warnings.append(f"chart {label or './'} could not be read, so its images were not checked: {e}")
        return
    deps = [f"{d.get('name', '')} {d.get('version', '')}".strip() for d in chart.dependencies if d.get("name")]
    out.charts.append(ChartInfo(label + "Chart.yaml", chart.name, chart.version, deps))
    for vi in found:
        if vi.needs_tag or vi.note:
            why = f"the chart's appVersion {vi.app_version} is never used as a tag" if vi.needs_tag else vi.note
            out.unchecked.append(
                Unchecked(
                    vi.ref.removesuffix(":latest"), f"no tag set in {vi.origin} ({why})", tag_hint(vi.tag_key or vi.key)
                )
            )
        else:
            out.images.append(ImageRef(vi.ref, vi.origin))
    for ref, origin in template_images(chart.dir, label):
        if TAGGED.search(ref.rsplit("/", 1)[-1]):
            out.images.append(ImageRef(ref, origin))
        else:
            out.unchecked.append(
                Unchecked(ref, f"no tag in {origin}", f"give the image a tag or digest in {origin.rsplit(':', 1)[0]}")
            )


def find(ctx: RepoContext, files: list[str]) -> Sources:
    out = Sources()
    for rel_dir in top_level([posixpath.dirname(f) for f in files]):
        _chart(ctx, rel_dir, out)
    return out


plugin = Plugin(
    "helm-images",
    __version__,
    (Source("helm-images", ("docker",), lambda rel: name_of(rel) == "Chart.yaml", find),),
    description="images of Helm charts in the repository (values.yaml, templates, vendored dependency charts)",
)
