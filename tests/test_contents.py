import io
import json
from collections.abc import Mapping
from pathlib import Path

import pytest
from vulnscanner.image import contents, layers
from vulnscanner.model import Component

import imagekit as ik
from vulnscanner_plugins import apk, dotnet, dpkg, go, java, node, python, rpm

READERS = [p for m in (apk, dotnet, dpkg, go, java, node, python, rpm) for p in m.plugin.provides]


def parse(
    files: Mapping[str, bytes], probed: Mapping[str, Mapping[str, bytes]] | None = None
) -> tuple[list[Component], list[str]]:
    comps, notes, _ = contents.parse(READERS, files, probed)
    return comps, notes


DEBIAN_RELEASE = b'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
DPKG = (
    b"Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1~deb12u2\n"
    b"Description: x\n more\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\n"
    b"Package: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.2.13.dfsg-1\n"
)


def debian_layers() -> list[bytes]:
    return [
        ik.layer(
            ik.files(
                ("usr/lib/os-release", DEBIAN_RELEASE),
                ("etc/os-release", "../usr/lib/os-release"),
                ("var/lib/dpkg/status", DPKG),
                ("app/old.txt", b"x"),
                ("tmp/junk/a", b"x"),
            )
        ),
        ik.layer(
            ik.files(
                ("app/.wh.old.txt", b""),
                ("tmp/junk/.wh..wh..opq", b""),
                ("tmp/junk/b", b"y"),
                ("../escape", b"no"),
                (
                    "app/App.deps.json",
                    json.dumps(
                        {
                            "libraries": {
                                "Newtonsoft.Json/12.0.1": {"type": "package"},
                                "App/1.0.0": {"type": "project"},
                            }
                        }
                    ).encode(),
                ),
            ),
            compress="zstd",
        ),
    ]


def test_contents_debian_and_dotnet(tmp_path: Path) -> None:
    fs = layers.read(
        ik.oci_layout(tmp_path / "img", debian_layers()), contents.wanted_by(READERS), contents.probes(READERS)
    )
    comps, notes = parse(fs.files, fs.probed)
    got = {(c.name, c.version, c.ecosystem, c.source_package) for c in comps}
    assert got == {
        ("libssl3", "3.0.11-1~deb12u2", "Debian:12", "openssl"),
        ("zlib1g", "1:1.2.13.dfsg-1", "Debian:12", "zlib"),
        ("Newtonsoft.Json", "12.0.1", "NuGet", ""),
    }
    assert notes == []
    assert any(c.purl == "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12" for c in comps)


def test_contents_alpine_rpm_node_python_go() -> None:
    files = {
        "etc/os-release": b"ID=alpine\nVERSION_ID=3.20.3\n",
        "lib/apk/db/installed": b"P:libcrypto3\nV:3.3.2-r0\no:openssl\n\nP:musl\nV:1.2.5-r0\n",
        "usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.8/Microsoft.NETCore.App.deps.json": b"{}",
        "app/node_modules/@scope/pkg/package.json": b'{"name": "@scope/pkg", "version": "1.0.0"}',
        "usr/lib/python3/site-packages/requests-2.31.0.dist-info/METADATA": b"Name: requests\nVersion: 2.31.0\n\nbody",
    }
    probed = {
        "go": {
            "usr/bin/tool": go.probe(
                "x",
                io.BytesIO(
                    ik.go_binary(
                        "go1.21.3",
                        "path\tex.com/tool\nmod\tex.com/tool\t(devel)\t\ndep\tgolang.org/x/net\tv0.17.0\th1:x\n"
                        "dep\tgithub.com/a/b\tv1.0.0\th1:y\n=>\tgithub.com/fork/b\tv1.0.1\th1:z",
                    )
                ),
            )
            or b"",
        }
    }
    comps, notes = parse(files, probed)
    got = {(c.name, c.version, c.ecosystem) for c in comps}
    assert got == {
        ("libcrypto3", "3.3.2-r0", "Alpine:v3.20"),
        ("musl", "1.2.5-r0", "Alpine:v3.20"),
        ("Microsoft.NETCore.App.Runtime.linux-musl-x64", "8.0.8", "NuGet"),
        ("@scope/pkg", "1.0.0", "npm"),
        ("requests", "2.31.0", "PyPI"),
        ("stdlib", "1.21.3", "Go"),
        ("golang.org/x/net", "0.17.0", "Go"),
        ("github.com/fork/b", "1.0.1", "Go"),
    }
    assert next(c for c in comps if c.name == "libcrypto3").source_package == "openssl"
    assert next(c for c in comps if c.name == "libcrypto3").purl == (
        "pkg:apk/alpine/libcrypto3@3.3.2-r0?distro=alpine-3.20.3&origin=openssl"
    )
    assert notes == []


def test_contents_rpm_and_unknown_distro() -> None:
    db = ik.rpmdb(ik.rpm_header("openssl-libs", "3.0.7", "27.el9", epoch=1), ik.rpm_header("gpg-pubkey", "1", "1"))
    comps, _ = parse({"etc/os-release": b"ID=rocky\nVERSION_ID=9.4\n", "var/lib/rpm/rpmdb.sqlite": db})
    assert [(c.name, c.version, c.ecosystem) for c in comps] == [("openssl-libs", "1:3.0.7-27.el9", "Rocky Linux:9")]
    comps, notes = parse({"etc/os-release": b"ID=photon\nVERSION_ID=5.0\n", "var/lib/rpm/rpmdb.sqlite": db})
    assert comps == [] and "OSV has no advisories" in notes[0]
    _, notes = parse({"var/lib/rpm/Packages": b"bdb"})
    assert "Berkeley DB" in notes[0]


def test_java_archives() -> None:
    pom = b"groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"
    inner = ik.jar(
        {"META-INF/maven/org.yaml/snakeyaml/pom.properties": b"groupId=org.yaml\nartifactId=snakeyaml\nversion=1.33\n"}
    )
    files = {
        "app/app.war": ik.jar({"WEB-INF/lib/snakeyaml-1.33.jar": inner, "META-INF/MANIFEST.MF": b""}),
        "lib/log4j-core-2.14.1.jar": ik.jar({"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": pom}),
        "lib/ojdbc11-23.3.0.jar": ik.jar({"oracle/x.class": b""}),
        "lib/orai18n.jar": ik.jar({"META-INF/MANIFEST.MF": b"Implementation-Version: __Build-23\n"}),
        "lib/mystery.jar": ik.jar({"a.class": b""}),
        "jdk/lib/jrt-fs.jar": ik.jar({"a.class": b""}),
    }
    comps, notes = java.parse(files)
    assert {(c.name, c.version) for c in comps} == {
        ("org.yaml:snakeyaml", "1.33"),
        ("org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("com.oracle.database.jdbc:ojdbc11", "23.3.0"),
        ("com.oracle.database.nls:orai18n", "23.3.0"),
    }
    assert "1 Java archive(s)" in notes[0] and "/lib/mystery.jar" in notes[0]


SESSIONLOCK = {
    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nLiquibase-Package: com.github.blagerweij.sessionlock\n",
    "com/github/blagerweij/sessionlock/SessionLockService.class": b"",
}


def test_java_known_jar_confirmed_by_its_package() -> None:
    comps, notes = java.parse({"liquibase/lib/liquibase-sessionlock-1.6.9.jar": ik.jar(SESSIONLOCK)})
    assert [(c.name, c.version, c.ecosystem, c.purl) for c in comps] == [
        (
            "com.github.blagerweij:liquibase-sessionlock",
            "1.6.9",
            "Maven",
            "pkg:maven/com.github.blagerweij/liquibase-sessionlock@1.6.9",
        )
    ]
    assert notes == []


@pytest.mark.parametrize(
    ("path", "entries"),
    [
        ("lib/liquibase-sessionlock-1.6.9.jar", {"org/other/SessionLockService.class": b""}),
        ("lib/liquibase-sessionlock-1.6.9.jar", {"com/github/blagerweij/sessionlock/SessionLockService.java": b""}),
        ("lib/liquibase-sessionlock.jar", SESSIONLOCK),
        ("lib/my-locks-1.6.9.jar", SESSIONLOCK),
    ],
    ids=["other package", "sources only", "no version", "other name"],
)
def test_java_unconfirmed_jar_stays_unidentified(path: str, entries: dict[str, bytes]) -> None:
    comps, notes = java.parse({path: ik.jar(entries)})
    assert comps == []
    assert "1 Java archive(s)" in notes[0] and f"/{path}" in notes[0]


def test_go_old_format_is_a_note() -> None:
    _, notes = go.parse({"bin/x": b"\xff Go buildinf:" + bytes([8, 0]) + b"\0" * 40})
    assert "before Go 1.18" in notes[0]


def test_java_entry_count_budget_stops_expansion() -> None:
    pom = b"groupId=org.example\nartifactId=late\nversion=1.0.0\n"
    nested = ik.jar({"META-INF/maven/org.example/late/pom.properties": pom})
    entries: dict[str, bytes] = {f"classes/C{i}.class": b"" for i in range(6)}
    entries["WEB-INF/lib/late-1.0.0.jar"] = nested
    comps, notes = java.parse({"app/bomb.war": ik.jar(entries)}, max_total_entries=4)
    assert comps == []
    assert any("bomb.war" in n and "entry limit (4)" in n for n in notes)


def test_java_nested_bytes_budget_stops_expansion() -> None:
    jar_a = ik.jar(
        {"META-INF/maven/org.example/first/pom.properties": b"groupId=org.example\nartifactId=first\nversion=1.0.0\n"}
    )
    jar_b = ik.jar(
        {"META-INF/maven/org.example/second/pom.properties": b"groupId=org.example\nartifactId=second\nversion=2.0.0\n"}
    )
    war = ik.jar({"WEB-INF/lib/first-1.0.0.jar": jar_a, "WEB-INF/lib/second-2.0.0.jar": jar_b})
    budget = len(jar_a) + len(jar_b) - 1
    comps, notes = java.parse({"app/app.war": war}, max_total_nested_bytes=budget)
    assert [(c.name, c.version) for c in comps] == [("org.example:first", "1.0.0")]
    assert any("app.war" in n and f"nested archive byte limit ({budget} bytes)" in n for n in notes)
