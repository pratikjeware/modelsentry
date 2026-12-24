"""Checks packages against their registry and the OSV database (README section 6.6).

* ``MCP-PKG-003``: installing the package runs code.
* ``MCP-PKG-004``: the version has a known vulnerability or is known malware.
* ``MCP-PKG-005``: the package or version does not exist.
* ``MCP-PKG-006``: the package is only a few days old.

Pure functions over registry documents; :mod:`modelsentry.mcp.registry` fetches them.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from modelsentry.findings import Severity
from modelsentry.mcp.package_refs import Ecosystem, PackageRef
from modelsentry.mcp.registry import Registry
from modelsentry.models.text import shorten
from modelsentry.rules import (
    MCP_INSTALL_SCRIPT,
    MCP_MISSING,
    MCP_NEW_PACKAGE,
    MCP_VULNERABLE,
    Rule,
)

NEW_PACKAGE_AGE = timedelta(days=30)
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
# Fetching, decoding or evaluating code during installation.
_DOWNLOADER = re.compile(
    r"\b(?:curl|wget|powershell|pwsh|iwr|Invoke-\w+|eval|base64|certutil|bitsadmin)\b"
    r"|\bnode\s+(?:-e|--eval|-p)\b|\bpython3?\s+-c\b|https?://|\|\s*(?:ba|z)?sh\b",
    re.IGNORECASE,
)
_GITHUB_SEVERITY = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


@dataclass(frozen=True, slots=True)
class Observation:
    """One fact about a package, ready to become a finding.

    Attributes:
        rule: The rule it falls under.
        severity: Severity of this occurrence.
        message: One-line explanation.
    """

    rule: Rule
    severity: Severity
    message: str


@dataclass(frozen=True, slots=True)
class _Release:
    """The version that would run.

    Attributes:
        version: Version number as published.
        created: When the package (not the version) was first published.
        install_code: What runs during installation, if anything.
    """

    version: str
    created: datetime | None
    install_code: str | None


def check_package(ref: PackageRef, registry: Registry, now: datetime) -> list[Observation]:
    """Look one package up.

    Args:
        ref: A package with a name. Without an exact version the latest one is checked,
            which may differ from what a version range selects.
        registry: Source of registry documents and vulnerability records.
        now: Current time, for the age of the package.

    Raises:
        RegistryError: A lookup failed, so the package was not fully checked.
    """
    if ref.name is None:
        return []
    label = f"{ref.ecosystem} package {shorten(ref.name)}"
    document = registry.package(ref.ecosystem, ref.name)
    if document is None:
        # Nobody else can publish in an npm scope, but anyone can take a free plain name.
        severity = Severity.MEDIUM if ref.name.startswith("@") else MCP_MISSING.severity
        missing = Observation(MCP_MISSING, severity, f"{label} does not exist in the registry")
        return [missing, *_removed(ref, ref.name, registry, label)]
    npm = ref.ecosystem is Ecosystem.NPM
    release = (_npm_release if npm else _pypi_release)(document, ref.version)
    if release is None:
        message = f"{label} has no version {shorten(ref.version or 'latest')}"
        missing = Observation(MCP_MISSING, Severity.MEDIUM, message)
        return [missing, *_removed(ref, ref.name, registry, label)]
    label += f" {shorten(release.version)}"
    found = list(_install(release, label))
    if release.created and now - release.created < NEW_PACKAGE_AGE:
        days = max((now - release.created).days, 0)
        message = f"{label} was first published {days} day(s) ago"
        found.append(Observation(MCP_NEW_PACKAGE, MCP_NEW_PACKAGE.severity, message))
    records = registry.vulnerabilities(ref.ecosystem, ref.name, release.version)
    return found + list(_vulnerabilities(records, label))


def _removed(ref: PackageRef, name: str, registry: Registry, label: str) -> list[Observation]:
    """Whether something missing was malware: registries delete it, OSV remembers it."""
    records = registry.vulnerabilities(ref.ecosystem, name, ref.version)
    malware = [record for record in records if str(record.get("id")).startswith("MAL-")]
    return list(_vulnerabilities(malware, label))


def _install(release: _Release, label: str) -> Iterator[Observation]:
    if release.install_code is None:
        return
    risky = _DOWNLOADER.search(release.install_code)
    severity = Severity.HIGH if risky else MCP_INSTALL_SCRIPT.severity
    message = f"installing {label} runs {shorten(release.install_code)}"
    yield Observation(MCP_INSTALL_SCRIPT, severity, message)


def _vulnerabilities(records: list[dict[str, object]], label: str) -> Iterator[Observation]:
    reported: set[str] = set()
    # GitHub's records come first: they carry a severity, their PyPI copies do not.
    for record in sorted(records, key=lambda r: not str(r.get("id")).startswith("GHSA-")):
        identifier = str(record.get("id"))
        aliases = record.get("aliases")
        names = {identifier, *map(str, aliases if isinstance(aliases, list) else [])}
        if record.get("withdrawn") or names & reported:
            continue
        reported |= names
        if identifier.startswith("MAL-"):
            message = f"{label} is known malware: {shorten(identifier)}"
            yield Observation(MCP_VULNERABLE, Severity.CRITICAL, message)
            continue
        details = record.get("database_specific")
        rating = details.get("severity") if isinstance(details, dict) else None
        severity = _GITHUB_SEVERITY.get(str(rating), Severity.MEDIUM)
        text = f"{identifier}: {record.get('summary') or 'no summary'}"
        yield Observation(MCP_VULNERABLE, severity, f"{label} is affected by {shorten(text)}")


def _mapping(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _npm_release(document: dict[str, object], version: str | None) -> _Release | None:
    wanted = version or _mapping(document.get("dist-tags")).get("latest")
    manifest = _mapping(document.get("versions")).get(str(wanted))
    if not isinstance(manifest, dict):
        return None
    scripts = _mapping(manifest.get("scripts"))
    parts = [f"{name}: {scripts[name]}" for name in _INSTALL_SCRIPTS if scripts.get(name)]
    if not parts and manifest.get("gypfile"):
        parts = ["node-gyp rebuild"]  # what npm runs when a package has a binding.gyp
    created = _timestamp(_mapping(document.get("time")).get("created"))
    return _Release(str(wanted), created, "; ".join(parts) or None)


def _pypi_release(document: dict[str, object], version: str | None) -> _Release | None:
    wanted = _py_version(str(version or _mapping(document.get("info")).get("version")))
    releases = _mapping(document.get("releases"))
    published = next((v for v in releases if _py_version(v) == wanted), None)
    if published is None:
        return None
    files = _files(releases[published])
    wheels = [file for file in files if file.get("packagetype") == "bdist_wheel"]
    times = [
        time
        for release in releases.values()
        for file in _files(release)
        if (time := _timestamp(file.get("upload_time_iso_8601")))
    ]
    code = None if wheels else "its own build script, because there is no wheel"
    return _Release(published, min(times, default=None), code)


def _files(release: object) -> list[dict[str, object]]:
    return [f for f in release if isinstance(f, dict)] if isinstance(release, list) else []


def _py_version(version: str) -> str:
    """``1.0`` and ``1.0.0`` name the same release."""
    return re.sub(r"(?:\.0)+$", "", version.strip().casefold())


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        time = datetime.fromisoformat(value)
    except ValueError:
        return None
    return time if time.tzinfo else time.replace(tzinfo=UTC)
