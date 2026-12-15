"""Builds small OCI image layouts and archives for tests."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sqlite3
import struct
import tarfile
import zipfile
from pathlib import Path

from compression import zstd

Entry = tuple[str, bytes | str, int]  # (path, bytes = file / str = symlink target, mode)


def layer(entries: list[Entry], compress: str = "gzip") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, content, mode in entries:
            info = tarfile.TarInfo(path)
            info.mode = mode
            if isinstance(content, str):
                info.type, info.linkname = tarfile.SYMTYPE, content
                tf.addfile(info)
            else:
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
    raw = buf.getvalue()
    return {"gzip": gzip.compress, "zstd": zstd.compress, "none": lambda b: b}[compress](raw)


def files(*pairs: tuple[str, bytes | str], mode: int = 0o644) -> list[Entry]:
    return [(p, c, mode) for p, c in pairs]


def _put(blobs: Path, data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    return "sha256:" + digest


def oci_layout(dest: Path, layers: list[bytes], multi_arch: bool = False) -> Path:
    blobs = dest / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    config = _put(blobs, b"{}")
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 2},
        "layers": [
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": _put(blobs, b)} for b in layers
        ],
    }
    mdigest = _put(blobs, json.dumps(manifest).encode())
    entry = {
        "mediaType": manifest["mediaType"],
        "digest": mdigest,
        "platform": {"os": "linux", "architecture": "amd64"},
    }
    entries = [entry]
    if multi_arch:
        arm = {
            **entry,
            "digest": _put(blobs, b'{"layers": []}'),
            "platform": {"os": "linux", "architecture": "arm64"},
        }
        index = {"schemaVersion": 2, "manifests": [arm, entry]}
        entries = [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": _put(blobs, json.dumps(index).encode()),
            }
        ]
    (dest / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    (dest / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": entries}))
    return dest


def docker_archive(dest: Path, layers: list[bytes]) -> Path:
    """The pre-Docker-25 `docker save` format: manifest.json naming <id>/layer.tar files."""
    with tarfile.open(dest, "w") as tf:
        names = []
        for i, data in enumerate(layers):
            name = f"layer{i}/layer.tar"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
            names.append(name)
        m = json.dumps([{"Config": "c.json", "RepoTags": ["x:1"], "Layers": names}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(m)
        tf.addfile(info, io.BytesIO(m))
    return dest


def rpm_header(name: str, version: str, release: str, epoch: int = 0) -> bytes:
    data, entries = b"", []
    for tag, value in ((1000, name), (1001, version), (1002, release)):
        entries.append(struct.pack(">iIiI", tag, 6, len(data), 1))
        data += value.encode() + b"\0"
    if epoch:
        data += b"\0" * (-len(data) % 4)
        entries.append(struct.pack(">iIiI", 1003, 4, len(data), 1))
        data += struct.pack(">i", epoch)
    return struct.pack(">II", len(entries), len(data)) + b"".join(entries) + data


def rpmdb(*headers: bytes) -> bytes:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    db.executemany("INSERT INTO Packages (blob) VALUES (?)", [(h,) for h in headers])
    db.commit()
    return bytes(db.serialize())


def _varint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def go_binary(version: str, modinfo: str) -> bytes:
    mod = b"0" * 16 + modinfo.encode() + b"\n" + b"1" * 16
    blob = b"\xff Go buildinf:" + bytes([8, 2]) + b"\0" * 16
    blob += _varint(len(version)) + version.encode() + _varint(len(mod)) + mod
    return b"\x7fELF" + b"\0" * 5000 + blob + b"\0" * 100


def jar(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()
