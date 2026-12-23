"""Tests for the package checks MCP-PKG-001 and 002."""

import pytest

from modelsentry.findings import Finding, Severity
from modelsentry.mcp.config_parse import McpConfig, McpServer, Transport
from modelsentry.mcp.package_refs import Ecosystem
from modelsentry.mcp.package_rules import (
    _distance_within,
    _known_packages,
    audit_config,
    lookalike_of,
)

NPM, PYPI = Ecosystem.NPM, Ecosystem.PYPI


def audit(*line: str) -> list[Finding]:
    server = McpServer("s", "mcpServers", Transport.STDIO, command=line[0], args=line[1:])
    return audit_config(McpConfig("c.json", (server,), ()))


def test_unpinned_package() -> None:
    (finding,) = audit("npx", "-y", "@modelcontextprotocol/server-filesystem", "/data")
    assert finding.rule_id == "MCP-PKG-001"
    assert finding.severity is Severity.MEDIUM
    assert str(finding.location) == "c.json:mcpServers > s"
    assert finding.message == (
        "runs npm package @modelcontextprotocol/server-filesystem without a fixed version"
    )


def test_unpinned_repository() -> None:
    (finding,) = audit("uvx", "--from", "git+https://h.test/r", "cmd")
    assert finding.message == "runs code from git+https://h.test/r without a fixed version"
    assert audit("uvx", "--from", f"git+https://h.test/r@{'0' * 40}", "cmd") == []


def test_pinned_and_local_servers_are_clean() -> None:
    assert audit("npx", "@modelcontextprotocol/server-filesystem@2.5.0") == []
    assert audit("node", "server.js") == []
    remote = McpServer("r", "mcpServers", Transport.HTTP, url="https://x.test")
    assert audit_config(McpConfig("c.json", (remote,), ())) == []


def test_lookalike_is_reported_with_the_real_name() -> None:
    (finding,) = audit("npx", "@modelcontextprotocl/server-filesystem@1.0.0")
    assert finding.rule_id == "MCP-PKG-002"
    assert finding.severity is Severity.HIGH
    assert finding.message.endswith("looks like @modelcontextprotocol/server-filesystem")


@pytest.mark.parametrize(
    ("name", "ecosystem", "expected"),
    [
        ("chrome-devtool-mcp", NPM, "chrome-devtools-mcp"),
        ("chrome-devtosl-mcp", NPM, "chrome-devtools-mcp"),
        ("Chrome-Devtools-Mcp", NPM, "chrome-devtools-mcp"),
        ("playwright-mcp", NPM, "@playwright/mcp"),
        ("modelcontextprotocol-server-memory", NPM, "@modelcontextprotocol/server-memory"),
        ("mcp-server-fetsh", PYPI, "mcp-server-fetch"),
        ("mcpserverfetch", PYPI, "mcp-server-fetch"),
        ("chrome-devtools-mcp", NPM, None),
        ("MCP_Server.Fetch", PYPI, None),
        ("@modelcontextprotocol/server-memorx", NPM, None),
        ("ast-mcp-server", NPM, None),
        ("my-company-tools", NPM, None),
        ("a" * 100_000, NPM, None),
    ],
)
def test_lookalike_of(name: str, ecosystem: Ecosystem, expected: str | None) -> None:
    assert lookalike_of(name, ecosystem) == expected


@pytest.mark.parametrize(
    ("left", "right", "distance"),
    [
        ("abc", "abc", 0),
        ("abc", "acb", 1),
        ("abc", "ab", 1),
        ("abcd", "badc", 2),
        ("abc", "xyz", 3),
    ],
)
def test_edit_distance(left: str, right: str, distance: int) -> None:
    assert _distance_within(left, right, distance)
    assert distance == 0 or not _distance_within(left, right, distance - 1)


def test_known_names_do_not_resemble_each_other() -> None:
    for ecosystem, names in _known_packages().items():
        assert names
        assert all(lookalike_of(name, ecosystem) is None for name in names.values())
