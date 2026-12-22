"""Java archives (.jar, .war, .ear) and the archives nested in them (WEB-INF/lib, BOOT-INF/lib): Maven
coordinates from META-INF/maven/**/pom.properties; for JARs without them, a table of known JARs (Oracle
JDBC, OSGi bundles named after a sub-package) and the version from the file name or MANIFEST.MF."""

from __future__ import annotations

import io
import posixpath
import re
import zipfile
from collections.abc import Mapping

from vulnscanner.plugin import Component, Found, Plugin, component, make_purl

from . import __version__
from ._kit import Reader

EXTS = (".jar", ".war", ".ear")
MAX_NESTED = 128 << 20
VERSION = re.compile(r"^\d+(\.\d+)*([.\-+_][\w.\-+]*)?$")
SUFFIX = re.compile(r"-(\d[\w.\-]*)$")
JDK_INTERNAL = {"jrt-fs"}
ORACLE = "com.oracle.database."
KNOWN = {
    **{
        n: f"com.oracle.database.jdbc:{n}"
        for n in ("ojdbc6", "ojdbc8", "ojdbc10", "ojdbc11", "ojdbc17", "ucp", "ucp11", "ucp17", "rsi")
    },
    "orai18n": "com.oracle.database.nls:orai18n",
    "xdb": "com.oracle.database.xml:xdb",
    "xmlparserv2": "com.oracle.database.xml:xmlparserv2",
    "oraclepki": "com.oracle.database.security:oraclepki",
    "osdt_core": "com.oracle.database.security:osdt_core",
    "osdt_cert": "com.oracle.database.security:osdt_cert",
    "ons": "com.oracle.database.ha:ons",
    "simplefan": "com.oracle.database.ha:simplefan",
    "liquibase-core": "org.liquibase:liquibase-core",
    "picocli": "info.picocli:picocli",
    "h2": "com.h2database:h2",
    "liquibase-sessionlock": "com.github.blagerweij:liquibase-sessionlock",
}
# Known JARs that must also contain classes of this package: the file name alone doesn't identify them. A package
# never yields coordinates by itself, because groupIds often differ from it (org.wiremock ships com.github.tomakehurst).
PACKAGES = {"liquibase-sessionlock": "com/github/blagerweij/sessionlock/"}


def wanted(path: str) -> bool:
    return path.lower().endswith(EXTS)


def base_name(path: str) -> tuple[str, str]:
    """ "ojdbc11-23.9.0.25.07.jar" -> ("ojdbc11", "23.9.0.25.07")."""
    b = posixpath.basename(path).lower()
    for ext in EXTS:
        b = b.removesuffix(ext)
    m = SUFFIX.search(b)
    return (b[: m.start()], m[1]) if m else (b, "")


def manifest_version(z: zipfile.ZipFile) -> str:
    try:
        text = z.read("META-INF/MANIFEST.MF").decode(errors="replace")
    except KeyError:
        return ""
    head: dict[str, str] = {}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if sep:
            head.setdefault(k.strip(), v.strip())
    return next((head[k] for k in ("Implementation-Version", "Bundle-Version") if VERSION.match(head.get(k, ""))), "")


def has_classes(z: zipfile.ZipFile, package: str) -> bool:
    return any(n.startswith(package) and n.endswith(".class") for n in z.namelist())


def _pom_component(path: str, raw: bytes) -> Component | None:
    props = dict(line.split("=", 1) for line in raw.decode(errors="replace").splitlines() if "=" in line)
    g, a, v = (props.get(k, "").strip() for k in ("groupId", "artifactId", "version"))
    if g and a and VERSION.match(v):
        return component(f"{g}:{a}", v, "Maven", path)
    return None


def _scan_nested_archive(
    path: str, z: zipfile.ZipFile, name: str, depth: int, out: list[Component], unknown: list[str]
) -> None:
    nested = f"{path}!/{name}"
    try:
        with zipfile.ZipFile(io.BytesIO(z.read(name))) as inner:
            archive(nested, inner, depth + 1, out, unknown)
    except zipfile.BadZipFile:
        unknown.append(nested)


def _identify_fallback_jar(path: str, z: zipfile.ZipFile, out: list[Component], unknown: list[str]) -> None:
    base, file_version = base_name(path)
    if base in JDK_INTERNAL or path.lower().endswith((".war", ".ear")):
        return
    version = file_version if VERSION.match(file_version) else manifest_version(z)
    known = base in KNOWN and (base not in PACKAGES or has_classes(z, PACKAGES[base]))
    if known and (version or KNOWN[base].startswith(ORACLE)):
        out.append(component(KNOWN[base], version, "Maven", path))
    else:
        unknown.append(path)


def archive(path: str, z: zipfile.ZipFile, depth: int, out: list[Component], unknown: list[str]) -> None:
    found = False
    for name in z.namelist():
        if name.startswith("META-INF/maven/") and name.endswith("/pom.properties"):
            if (comp := _pom_component(path, z.read(name))) is not None:
                out.append(comp)
                found = True
        elif depth < 2 and name.lower().endswith(EXTS) and z.getinfo(name).file_size <= MAX_NESTED:
            _scan_nested_archive(path, z, name, depth, out, unknown)
    if not found:
        _identify_fallback_jar(path, z, out, unknown)


def oracle_companions(comps: list[Component]) -> None:
    """Oracle releases its JDBC companion JARs with the driver: give versionless ones the driver's version."""
    driver = {posixpath.dirname(c.sources[0]): c.version for c in comps if c.name.startswith(ORACLE + "jdbc:ojdbc")}
    for c in comps:
        if c.name.startswith(ORACLE) and not c.version:
            c.version = driver.get(posixpath.dirname(c.sources[0]), "")
            c.purl = make_purl(c.name, c.version, "Maven")


def parse(files: Mapping[str, bytes]) -> tuple[list[Component], list[str]]:
    out: list[Component] = []
    unknown: list[str] = []
    for path in sorted(p for p in files if wanted(p)):
        try:
            with zipfile.ZipFile(io.BytesIO(files[path])) as z:
                archive(path, z, 0, out, unknown)
        except (zipfile.BadZipFile, KeyError, OSError):
            unknown.append(path)
    oracle_companions(out)
    unknown += [c.sources[0] for c in out if not c.version]
    out = [c for c in out if c.version]
    notes = []
    if unknown:
        shown = ", ".join("/" + u for u in unknown[:10]) + (" …" if len(unknown) > 10 else "")
        notes.append(f"{len(unknown)} Java archive(s) couldn't be identified and were not checked: {shown}")
    return out, notes


plugin = Plugin(
    "java",
    __version__,
    (Reader("java", ("Maven",), wanted, lambda ctx: Found(*parse(ctx.files))),),
    description="Java archives: pom.properties, nested JARs, known JARs",
)
