"""Checks the packages in a client configuration (README section 6.6).

* ``MCP-PKG-001``: nothing fixes which version of the code runs.
* ``MCP-PKG-002``: the name looks like that of a well-known MCP package.

With a registry, every package is also looked up (:mod:`modelsentry.mcp.package_meta`).
"""

from collections.abc import Collection, Iterator
from datetime import datetime
from functools import cache
from importlib import resources

import yaml

from modelsentry.findings import Finding, Location
from modelsentry.mcp.config_parse import McpConfig
from modelsentry.mcp.errors import RegistryError
from modelsentry.mcp.package_meta import Observation, check_package
from modelsentry.mcp.package_refs import Ecosystem, PackageRef, package_refs
from modelsentry.mcp.registry import Registry
from modelsentry.models.text import shorten
from modelsentry.rules import MCP_LOOKALIKE, MCP_NEW_PACKAGE, MCP_UNPINNED

_MAX_NAME = 214
"""Longest name npm accepts; longer ones cannot be installed."""
_PUBLISHER_RULES = (MCP_LOOKALIKE, MCP_NEW_PACKAGE)
_LONG_NAME = 12
_SHORT_CORE = 4


class Lookups:
    """Registry lookups of one run: each package is asked for once, and failures are kept.

    Args:
        registry: Where to look packages up.
        now: Current time, for the age of packages.
    """

    def __init__(self, registry: Registry, now: datetime) -> None:
        """Start without results."""
        self._registry = registry
        self._now = now
        self._results: dict[PackageRef, list[Observation]] = {}
        self.failures: list[str] = []

    def check(self, ref: PackageRef) -> list[Observation]:
        """Look ``ref`` up; a failure is added to :attr:`failures` and gives no result."""
        if ref not in self._results:
            try:
                self._results[ref] = check_package(ref, self._registry, self._now)
            except RegistryError as exc:
                self._results[ref] = []
                self.failures.append(f"{shorten(ref.spec)} was not checked: {exc}")
        return self._results[ref]


def audit_config(
    config: McpConfig,
    lookups: Lookups | None = None,
    trusted_scopes: Collection[str] = frozenset(),
) -> list[Finding]:
    """Check every package the servers of a configuration run.

    Args:
        config: The parsed client configuration.
        lookups: Also ask the registries; ``None`` stays offline.
        trusted_scopes: npm scopes whose publisher is known. For their packages the rules
            that doubt the publisher (a similar name, a new package) do not apply.

    Returns:
        Findings in file order.
    """
    findings: list[Finding] = []
    for server in config.servers:
        if server.command is None:
            continue
        location = Location(config.path, shorten(f"{server.section} > {server.name}"))
        for ref in package_refs(server.command, server.args):
            evidence = {"package": shorten(ref.spec), "ecosystem": str(ref.ecosystem)}
            observations = [*_check(ref), *(lookups.check(ref) if lookups else [])]
            findings += [
                Finding(seen.rule.rule_id, seen.severity, seen.message, location, evidence)
                for seen in observations
                if seen.rule not in _PUBLISHER_RULES or not _in_scopes(ref, trusted_scopes)
            ]
    return findings


def _in_scopes(ref: PackageRef, scopes: Collection[str]) -> bool:
    scope, slash, _ = (ref.name or "").partition("/")
    return ref.ecosystem is Ecosystem.NPM and bool(slash) and scope in scopes


def _check(ref: PackageRef) -> Iterator[Observation]:
    spec = shorten(ref.spec)
    if ref.version is None:
        source = f"{ref.ecosystem} package" if ref.name else "code from"
        message = f"runs {source} {spec} without a fixed version"
        yield Observation(MCP_UNPINNED, MCP_UNPINNED.severity, message)
    known = lookalike_of(ref.name, ref.ecosystem) if ref.name else None
    if known:
        message = f"{ref.ecosystem} package {spec} looks like {known}"
        yield Observation(MCP_LOOKALIKE, MCP_LOOKALIKE.severity, message)


def lookalike_of(name: str, ecosystem: Ecosystem) -> str | None:
    """The well-known package that ``name`` could be mistaken for.

    Names are compared without separators and case. They look alike if they are equal then,
    or one edit apart (two for long names), where swapping two neighbours is one edit. Names
    with fewer than four letters besides "mcp" and "server" only match if they are equal.

    Args:
        name: Package name without version.
        ecosystem: Registry of the package.

    Returns:
        ``None`` if the package is itself well known or resembles none.

    Example:
        >>> lookalike_of("@modelcontextprotocl/server-filesystem", Ecosystem.NPM)
        '@modelcontextprotocol/server-filesystem'
    """
    known = _known_packages()[ecosystem]
    canonical = _canonical(name, ecosystem)
    if canonical in known or len(name) > _MAX_NAME:
        return None
    bare = _bare(name)
    for other in known.values():
        target = _bare(other)
        if _same_product(name, other) and bare != target:
            continue
        if _distance_within(bare, target, _allowed_edits(target)):
            return other
    return None


def _allowed_edits(target: str) -> int:
    """Edits that still count as a typing error of ``target``.

    ``axe-mcp-server`` and ``ast-mcp-server`` are one edit apart but unrelated: without the
    words every MCP package uses, too little is left to compare.
    """
    if len(target.replace("mcp", "").replace("server", "")) < _SHORT_CORE:
        return 0
    return 2 if len(target) >= _LONG_NAME else 1


def _canonical(name: str, ecosystem: Ecosystem) -> str:
    """One spelling per package: PyPI ignores case and the kind of separator, npm does not."""
    if ecosystem is Ecosystem.NPM:
        return name
    return name.casefold().replace("_", "-").replace(".", "-")


def _bare(name: str) -> str:
    return "".join(char for char in name.casefold() if char.isalnum())


def _same_product(name: str, other: str) -> bool:
    """Same npm scope: only the owner can publish there, so a similar name is no trick."""
    scope, slash, _ = name.partition("/")
    return bool(slash) and other.startswith(f"{scope}/")


def _distance_within(left: str, right: str, limit: int) -> bool:
    """Whether the Damerau-Levenshtein distance (adjacent swaps) is at most ``limit``."""
    if abs(len(left) - len(right)) > limit:
        return False
    before: list[int] = []
    previous = list(range(len(right) + 1))
    for i, char in enumerate(left, start=1):
        current = [i]
        for j, other in enumerate(right, start=1):
            cost = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char != other))
            if i > 1 and j > 1 and char == right[j - 2] and left[i - 2] == other:
                cost = min(cost, before[j - 2] + 1)
            current.append(cost)
        if min(current) > limit:
            return False
        before, previous = previous, current
    return previous[-1] <= limit


@cache
def _known_packages() -> dict[Ecosystem, dict[str, str]]:
    """Well-known names by ecosystem: canonical name to published name."""
    source = resources.files("modelsentry.mcp").joinpath("policies/known_packages.yaml")
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    return {
        ecosystem: {_canonical(name, ecosystem): name for name in data[str(ecosystem)]}
        for ecosystem in Ecosystem
    }
