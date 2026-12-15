"""Plugins only read and compute: no network, no subprocesses, no disk writes, no dynamic code. What they need
of that comes from the engine (RepoContext.runner, RepoContext.scratch_copy), where it is audited."""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "vulnscanner_plugins"
MODULES = sorted(SRC.rglob("*.py"))
FORBIDDEN_IMPORTS = {
    "urllib.request",
    "urllib.error",
    "http",
    "ssl",
    "socket",
    "subprocess",
    "shutil",
    "tempfile",
    "pickle",
    "marshal",
    "ctypes",
    "importlib",
    "multiprocessing",
    "asyncio",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open"}
FORBIDDEN_ATTRS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "remove"),
    ("os", "unlink"),
    ("os", "rename"),
    ("yaml", "load"),
    ("yaml", "unsafe_load"),
    ("yaml", "full_load"),
}
WRITES = {"write_text", "write_bytes", "mkdir", "touch", "unlink", "rename", "rmdir"}


def rel(p: Path) -> str:
    return p.relative_to(SRC).as_posix()


@pytest.mark.parametrize("path", MODULES, ids=rel)
def test_no_network_processes_or_writes(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods = [node.module]
        else:
            mods = []
        for m in mods:
            assert not any(m == f or m.startswith(f + ".") for f in FORBIDDEN_IMPORTS), f"{rel(path)} imports {m}"
            assert m != "os", f"{rel(path)} imports os"
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                assert f.id not in FORBIDDEN_CALLS, f"{rel(path)} calls {f.id}"
            if isinstance(f, ast.Attribute):
                assert f.attr not in WRITES, f"{rel(path)} calls .{f.attr}"
                if isinstance(f.value, ast.Name):
                    assert (f.value.id, f.attr) not in FORBIDDEN_ATTRS, f"{rel(path)} calls {f.value.id}.{f.attr}"
