"""Remembers what an MCP server offered when it was approved, and finds later changes.

A server can offer harmless tools until the user has approved it, and change them in an
update (a *rug pull*). A *pin* is a copy of a server's tools, prompts, resource templates and
instructions in a small SQLite database (ADR 0014). :func:`compare` is pure;
:class:`PinStore` does the reading and writing.

Resources are not pinned: they are data, such as the files of a folder, and change in normal
use.
"""

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from modelsentry.findings import Finding, Location
from modelsentry.mcp.definitions import ServerDefinitions
from modelsentry.mcp.errors import PinError
from modelsentry.models.text import shorten
from modelsentry.rules import MCP_PIN_ADDED, MCP_PIN_CHANGED, Rule

_NOT_PINNED = "resource"
_SCHEMA_VERSION = 1
_CREATE = (
    "CREATE TABLE pins (server TEXT PRIMARY KEY, pinned_at TEXT NOT NULL, "
    "definitions TEXT NOT NULL) STRICT"
)

type Definitions = dict[tuple[str, str], list[str]]
"""Canonical JSON of each definition, by kind and name. A server may repeat a name."""


@dataclass(frozen=True, slots=True)
class Pin:
    """What one server offered when it was pinned.

    Attributes:
        pinned_at: Time of the pin, ISO 8601 in UTC.
        definitions: Everything that was pinned.
    """

    pinned_at: str
    definitions: Definitions


def pinnable(server: ServerDefinitions) -> Definitions:
    """The definitions of a server in a form in which only real changes make a difference.

    Raises:
        PinError: A definition is nested too deeply.

    Example:
        >>> from modelsentry.mcp.definitions import parse_capture
        >>> (server,) = parse_capture({"tools": [{"title": "Add", "name": "add"}]}, "calc")
        >>> pinnable(server)
        {('tool', 'add'): ['{"name":"add","title":"Add"}']}
    """
    definitions: Definitions = {}
    for item in server.items:
        if item.kind == _NOT_PINNED:
            continue
        try:
            text = json.dumps(item.definition, sort_keys=True, separators=(",", ":"))
        except RecursionError as exc:
            msg = f"{shorten(server.name)}: {shorten(item.label)} is nested too deeply"
            raise PinError(msg) from exc
        definitions.setdefault((item.kind, item.name), []).append(text)
    return {key: sorted(texts) for key, texts in definitions.items()}


def compare(server: ServerDefinitions, pin: Pin, path: str) -> list[Finding]:
    """Find what changed since a server was pinned (MCP-PIN-001 and 002).

    Args:
        server: What the server offers now.
        pin: What it offered when it was pinned.
        path: The capture file, for locations.

    Returns:
        One finding per changed or new definition. A definition that is gone is not
        reported, because it can no longer influence the model.

    Raises:
        PinError: A definition is nested too deeply.
    """
    findings: list[Finding] = []
    for (kind, name), current in pinnable(server).items():
        pinned = pin.definitions.get((kind, name), [])
        if current == pinned:
            continue
        label = f"{kind} {name}".rstrip()
        # Every server has instructions, even if they are empty: new ones are a change.
        rule: Rule = MCP_PIN_CHANGED if pinned or kind == "instructions" else MCP_PIN_ADDED
        what = "is new" if rule is MCP_PIN_ADDED else f"changed ({_changes(pinned, current)})"
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                severity=rule.severity,
                message=f"{shorten(label)} {what} since the pin of {pin.pinned_at}",
                location=Location(path, shorten(f"{server.name} > {label}")),
                evidence={"pinned_sha256": _digest(pinned), "current_sha256": _digest(current)},
            )
        )
    return findings


def _changes(pinned: list[str], current: list[str]) -> str:
    """Names the fields that differ, or the number of definitions with the same name."""
    if len(pinned) != len(current):
        return f"{len(pinned)} definition(s) before, {len(current)} now"
    fields: set[str] = set()
    for before, after in zip(map(json.loads, pinned), map(json.loads, current), strict=True):
        # Compared as text, because Python considers 1, 1.0 and true equal.
        fields |= {
            key
            for key in before.keys() | after.keys()
            if (key in before, repr(before.get(key))) != (key in after, repr(after.get(key)))
        }
    return shorten(", ".join(sorted(fields)))


def _digest(definitions: list[str]) -> str:
    return hashlib.sha256("\n".join(definitions).encode()).hexdigest() if definitions else ""


class PinStore:
    """The database of pins, one per server name."""

    def __init__(self, path: Path) -> None:
        """Use the database at ``path``; it is created by the first :meth:`save`."""
        self._path = path

    def save(self, servers: list[ServerDefinitions], now: datetime) -> None:
        """Pin servers, replacing earlier pins of the same names. All are saved or none.

        Args:
            servers: The servers, with different names.
            now: Time of the pin, in UTC.

        Raises:
            PinError: The database cannot be written, or a name occurs twice.
        """
        rows = [
            (
                server.name,
                now.isoformat(timespec="seconds"),
                json.dumps([[*key, texts] for key, texts in pinnable(server).items()]),
            )
            for server in servers
        ]
        if len({name for name, _, _ in rows}) < len(rows):
            msg = "two servers have the same name; capture one with another --name"
            raise PinError(msg)
        with self._connect("rwc") as connection, connection:
            connection.executemany("INSERT OR REPLACE INTO pins VALUES (?, ?, ?)", rows)

    def load(self, server: str) -> Pin | None:
        """The pin of a server, or ``None`` if there is none.

        Raises:
            PinError: The database is missing, damaged or not a pin database.
        """
        with self._connect("ro") as connection:
            row = connection.execute(
                "SELECT pinned_at, definitions FROM pins WHERE server = ?", (server,)
            ).fetchone()
        if row is None:
            return None
        pinned_at, definitions = row
        try:
            entries = json.loads(definitions)
            return Pin(pinned_at, {(kind, name): texts for kind, name, texts in entries})
        except (ValueError, TypeError) as exc:
            msg = f"{self._path}: the pin of {shorten(server)} is damaged"
            raise PinError(msg) from exc

    @contextmanager
    def _connect(self, mode: str) -> Iterator[sqlite3.Connection]:
        """Open the database, with SQLite's ``ro`` or ``rwc`` mode."""
        if mode == "ro" and not self._path.exists():
            msg = f"no pins at {self._path}: run `modelsentry mcp pin` first"
            raise PinError(msg)
        try:
            if mode != "ro":
                self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            uri = f"{self._path.resolve().as_uri()}?mode={mode}"
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                self._check_schema(connection, create=mode != "ro")
                yield connection
        except (sqlite3.Error, OSError) as exc:
            msg = f"cannot use the pin database {self._path}: {exc}"
            raise PinError(msg) from exc

    def _check_schema(self, connection: sqlite3.Connection, *, create: bool) -> None:
        (version,) = connection.execute("PRAGMA user_version").fetchone()
        (tables,) = connection.execute("SELECT count(*) FROM sqlite_schema").fetchone()
        if create and version == 0 and tables == 0:
            with connection:
                connection.execute(_CREATE)
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        elif version != _SCHEMA_VERSION:
            msg = f"{self._path} is not a pin database of this version"
            raise PinError(msg)
