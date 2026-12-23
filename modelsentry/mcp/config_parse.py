"""Reads the MCP server list out of client configuration files.

Clients store the same information under different keys. The location in the document
decides how it is read, never the file name, so copies and backups parse too:

* ``mcpServers``: Claude Desktop, Claude Code ``.mcp.json``, Cursor, Copilot CLI;
* ``servers``: VS Code ``.vscode/mcp.json``;
* ``projects.<path>.mcpServers``: per-project servers in Claude Code's ``~/.claude.json``;
* the document root: the form without a wrapper that VS Code accepts in ``.mcp.json``.

Every place is searched, so a file cannot hide a server from this parser by using two of
them. Comments and trailing commas are accepted because VS Code accepts them.

A malformed entry becomes a problem in :attr:`McpConfig.problems` instead of an exception:
clients skip such entries and still start the others. Variables such as ``${API_KEY}`` are
kept as written; expanding them would copy secrets from this machine into reports.

Checked on 2026-12-23 against the Claude Code, Cursor, VS Code and
modelcontextprotocol.io documentation and VS Code's source at commit 002aecd5 (ADR 0008).
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from modelsentry.mcp.errors import McpConfigError
from modelsentry.models.limits import MIB
from modelsentry.models.text import shorten

MAX_CONFIG_BYTES = 16 * MIB
"""Claude Code keeps other state in ``~/.claude.json``, so it can reach several MiB."""

_ROOT = "(top level)"
_SECTIONS = ("mcpServers", "servers")
# A string (skipped, so that "http://" is no comment) or a comment. Both also match when
# unterminated, which keeps the scan linear; json.loads then rejects the document.
_STRING_OR_COMMENT = re.compile(
    r'"(?:[^"\\]|\\.)*+(?:"|\\?\Z)|//[^\r\n]*+|/\*.*?(?:\*/|\Z)', re.DOTALL
)
_STRING_OR_TRAILING_COMMA = re.compile(r'"(?:[^"\\]|\\.)*+(?:"|\\?\Z)|,(?=\s*+[}\]])', re.DOTALL)


class Transport(StrEnum):
    """How a client talks to a server."""

    STDIO = "stdio"
    HTTP = "http"
    SSE = "sse"
    WEBSOCKET = "ws"


_TRANSPORTS = {**{str(t): t for t in Transport}, "streamable-http": Transport.HTTP}


class _EntryError(Exception):
    """A server entry has a wrong shape (becomes an entry in ``McpConfig.problems``)."""


@dataclass(frozen=True, slots=True)
class McpServer:
    """One configured server.

    Attributes:
        name: Name the user gave the server.
        section: Where in the file it was found, e.g. ``"mcpServers"``.
        transport: Declared transport, or the one implied by ``command`` or ``url``.
        command: Program a stdio server is started with.
        args: Arguments of ``command``.
        env: Environment variables set for the server; ``None`` unsets one. The values
            are often secrets: never print them.
        url: Endpoint of a remote server.
        headers: HTTP headers sent to a remote server; also often secrets.
        headers_helper: Shell command Claude Code runs to compute headers.
    """

    name: str
    section: str
    transport: Transport
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str | None] = field(default_factory=dict, repr=False)
    url: str | None = None
    headers: Mapping[str, str | None] = field(default_factory=dict, repr=False)
    headers_helper: str | None = None


@dataclass(frozen=True, slots=True)
class McpConfig:
    """The servers of one configuration file.

    Attributes:
        path: The file as given by the user.
        servers: Well-formed servers in file order.
        problems: One message per entry or section that could not be understood.
    """

    path: str
    servers: tuple[McpServer, ...]
    problems: tuple[str, ...]


def load_config(path: Path) -> McpConfig:
    """Read a client configuration file.

    Args:
        path: The file to read.

    Raises:
        McpConfigError: The file is unreadable, too large, not a JSON object, or has no
            place that could hold MCP servers.
    """
    try:
        if not path.is_file():
            msg = f"{path} is not a regular file"
            raise McpConfigError(msg)
        with path.open("rb") as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        msg = f"cannot read {path}: {exc.strerror}"
        raise McpConfigError(msg) from exc
    if len(data) > MAX_CONFIG_BYTES:
        msg = f"{path} is larger than {MAX_CONFIG_BYTES} bytes"
        raise McpConfigError(msg)
    return parse_config(data, str(path))


def parse_config(data: bytes, path: str) -> McpConfig:
    """Parse the content of a client configuration file.

    Args:
        data: UTF-8 JSON, optionally with comments and trailing commas.
        path: Name used in error messages.

    Raises:
        McpConfigError: See :func:`load_config`.

    Example:
        >>> config = parse_config(b'{"mcpServers": {"a": {"command": "npx"}}}', "x.json")
        >>> config.servers[0].transport
        <Transport.STDIO: 'stdio'>
    """
    try:
        document = json.loads(_strip_json_extensions(data.decode("utf-8-sig")))
    except RecursionError as exc:
        msg = f"{path} is nested too deeply"
        raise McpConfigError(msg) from exc
    except ValueError as exc:  # JSONDecodeError, UnicodeDecodeError, over-long integers
        msg = f"{path} is not valid JSON: {exc}"
        raise McpConfigError(msg) from exc
    if not isinstance(document, dict):
        msg = f"{path} does not contain a JSON object"
        raise McpConfigError(msg)
    sections = list(_sections(document))
    if not sections:
        msg = f"{path} has no MCP servers section ('mcpServers' or 'servers')"
        raise McpConfigError(msg)
    servers: list[McpServer] = []
    problems: list[str] = []
    for section, entries in sections:
        if not isinstance(entries, dict):
            problems.append(f"{shorten(section)} is not an object")
            continue
        for name, entry in entries.items():
            try:
                servers.append(_server(name, section, entry))
            except _EntryError as exc:
                problems.append(f"server '{shorten(name)}' in {shorten(section)}: {exc}")
    return McpConfig(path, tuple(servers), tuple(problems))


def _strip_json_extensions(text: str) -> str:
    """Blank out comments and trailing commas, keeping line and column numbers."""

    def blank(match: re.Match[str]) -> str:
        token = match.group()
        return token if token.startswith('"') else re.sub(r"[^\r\n]", " ", token)

    return _STRING_OR_TRAILING_COMMA.sub(blank, _STRING_OR_COMMENT.sub(blank, text))


def _sections(document: dict[str, object]) -> Iterator[tuple[str, object]]:
    """Every place in the document that holds servers, as ``(label, entries)``."""
    for key in _SECTIONS:
        if key in document:
            yield key, document[key]
    projects = document.get("projects")
    if isinstance(projects, dict):
        for project, state in projects.items():
            if isinstance(state, dict) and "mcpServers" in state:
                yield f"projects.{project}.mcpServers", state["mcpServers"]
    unwrapped = {
        name: entry
        for name, entry in document.items()
        if isinstance(entry, dict)
        and (isinstance(entry.get("command"), str) or isinstance(entry.get("url"), str))
    }
    if unwrapped:
        yield _ROOT, unwrapped


def _server(name: str, section: str, entry: object) -> McpServer:
    if not isinstance(entry, dict):
        msg = "is not an object"
        raise _EntryError(msg)
    command = _string(entry, "command")
    url = _string(entry, "url")
    transport = _transport(entry.get("type"), command)
    if transport is Transport.STDIO and not command:
        msg = "has no 'command'"
        raise _EntryError(msg)
    if transport is not Transport.STDIO and not url:
        msg = "has no 'url'"
        raise _EntryError(msg)
    return McpServer(
        name=name,
        section=section,
        transport=transport,
        command=command,
        args=_strings(entry, "args"),
        env=_mapping(entry, "env"),
        url=url,
        headers=_mapping(entry, "headers"),
        headers_helper=_string(entry, "headersHelper"),
    )


def _transport(declared: object, command: str | None) -> Transport:
    if declared is None:
        return Transport.STDIO if command else Transport.HTTP
    transport = _TRANSPORTS.get(declared) if isinstance(declared, str) else None
    if transport is None:
        msg = f"has unknown type {shorten(repr(declared))}"
        raise _EntryError(msg)
    return transport


def _string(entry: dict[str, object], key: str) -> str | None:
    value = entry.get(key)
    if value is None or isinstance(value, str):
        return value
    msg = f"'{key}' is not a string"
    raise _EntryError(msg)


def _strings(entry: dict[str, object], key: str) -> tuple[str, ...]:
    value = entry.get(key)
    if value is None:
        return ()
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    msg = f"'{key}' is not a list of strings"
    raise _EntryError(msg)


def _mapping(entry: dict[str, object], key: str) -> dict[str, str | None]:
    value = entry.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        msg = f"'{key}' is not an object"
        raise _EntryError(msg)
    result: dict[str, str | None] = {}
    for name, item in value.items():
        # VS Code also accepts numbers, and null to unset a variable.
        if isinstance(item, bool) or not isinstance(item, str | int | float | None):
            msg = f"'{key}' has a value that is not a string, number or null"
            raise _EntryError(msg)
        result[name] = None if item is None else str(item)
    return result
