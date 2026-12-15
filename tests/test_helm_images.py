import io
import tarfile
from pathlib import Path

import yaml
from vulnscanner.plugin import RepoContext

from vulnscanner_plugins import helm_images


def write(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())


def tgz(name: str, files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, text in files.items():
            info = tarfile.TarInfo(f"{name}/{rel}")
            info.size = len(text.encode())
            tf.addfile(info, io.BytesIO(text.encode()))
    return buf.getvalue()


def test_chart_images(tmp_path: Path) -> None:
    chart = {
        "name": "shop",
        "version": "1.2.0",
        "appVersion": "9.9",
        "dependencies": [{"name": "redis", "version": "18.0.0"}],
    }
    values = {
        "global": {"imageRegistry": "mirror.test"},
        "api": {"image": {"repository": "shop/api", "tag": "2.0"}},
        "worker": {"image": {"repository": "shop/worker"}},  # no tag: appVersion is never used
        "sidecar": {"image": "busybox:1.36"},
        "redis": {"image": {"tag": "7.2.3"}},
    }
    template = (
        "spec:\n  containers:\n    - image: nginx:1.25.3\n    - image: {{ .Values.x }}\n    - image: untagged/thing\n"
    )
    sub = tgz(
        "redis",
        {
            "Chart.yaml": "name: redis\nversion: 18.0.0\n",
            "values.yaml": "image:\n  repository: bitnami/redis\n  tag: '7.0'\n",
        },
    )
    write(
        tmp_path,
        {
            "deploy/shop/Chart.yaml": yaml.safe_dump(chart),
            "deploy/shop/values.yaml": yaml.safe_dump(values),
            "deploy/shop/templates/deploy.yaml": template,
            "deploy/shop/charts/redis-18.0.0.tgz": sub,
        },
    )
    files = ["deploy/shop/Chart.yaml"]
    out = helm_images.find(RepoContext(tmp_path), files)
    assert sorted((i.ref, i.origin) for i in out.images) == [
        ("busybox:1.36", "deploy/shop/values.yaml: sidecar.image"),
        ("mirror.test/bitnami/redis:7.2.3", "deploy/shop/charts/redis/values.yaml: redis.image"),
        ("mirror.test/shop/api:2.0", "deploy/shop/values.yaml: api.image"),
        ("nginx:1.25.3", "deploy/shop/templates/deploy.yaml:3"),
    ]
    unchecked = {u.target: u for u in out.unchecked}
    assert "appVersion 9.9 is never used" in unchecked["mirror.test/shop/worker"].error
    assert "worker.image.tag" in unchecked["mirror.test/shop/worker"].hint
    assert "untagged/thing" in unchecked
    assert [(c.path, c.name, c.version, c.dependencies) for c in out.charts] == [
        ("deploy/shop/Chart.yaml", "shop", "1.2.0", ["redis 18.0.0"])
    ]


def test_vendored_dependency_charts_are_not_charts_of_their_own() -> None:
    assert helm_images.top_level(["a", "a/charts/redis", "b", "", "charts/x"]) == ["", "a", "b"]


def test_broken_chart_is_a_warning(tmp_path: Path) -> None:
    write(tmp_path, {"Chart.yaml": "name: x\n", "values.yaml": "a: [unclosed\n"})
    out = helm_images.find(RepoContext(tmp_path), ["Chart.yaml"])
    assert not out.images and "could not be read" in out.warnings[0]
