"""Local database of a sweep: which artifacts were selected, and what was found in them.

Every artifact is saved as soon as it is done, so an interrupted sweep continues where it
stopped. The database names artifacts whose problems may not have been reported yet. It stays
on this machine (``sweep/data/`` is ignored by git).
"""

import hashlib
import json
import logging
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import NoReturn

import typer

from modelsentry.errors import ModelSentryError
from modelsentry.findings import Finding, Severity
from modelsentry.models.text import printable, shorten

logger = logging.getLogger("modelsentry.sweep")

DEFAULT_DATABASE = Path("sweep/data/sweep.db")
MAX_CONSECUTIVE_FAILURES = 10
"""So many failures in a row mean that a service or the network is down, not the artifacts."""

_SCHEMA_VERSION = 1
_SCHEMA = """
BEGIN;
CREATE TABLE targets (
    source TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, listing TEXT NOT NULL,
    state TEXT NOT NULL, facts TEXT NOT NULL, error TEXT NOT NULL,
    PRIMARY KEY (source, name)
) STRICT;
CREATE TABLE findings (
    source TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL, rule_id TEXT NOT NULL,
    severity TEXT NOT NULL, message TEXT NOT NULL, evidence TEXT NOT NULL
) STRICT;
PRAGMA user_version = 1;
COMMIT;
"""


class SweepError(ModelSentryError):
    """The sweep cannot continue: a service or the database cannot be used."""


class TargetError(ModelSentryError):
    """One artifact could not be examined now; the next run tries it again."""


class Source(StrEnum):
    """Which sweep an artifact belongs to."""

    HUGGING_FACE = "huggingface"
    MCP = "mcp"


class State(StrEnum):
    """Progress of one artifact."""

    LISTED = "listed"
    DONE = "done"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class Target:
    """One artifact of the sample.

    Attributes:
        name: Unique name within its source.
        version: Version or commit that is examined; empty if there is none.
        listing: What the listing said about it (JSON object).
    """

    name: str
    version: str
    listing: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Outcome:
    """What an examination gave.

    Attributes:
        facts: Observations that are no findings (JSON object).
        findings: Findings, each with the path inside the artifact as location.
    """

    facts: dict[str, object]
    findings: Sequence[Finding] = ()


@dataclass(frozen=True, slots=True)
class Record:
    """A target together with its progress.

    Attributes:
        target: The artifact.
        state: Its progress.
        facts: See :class:`Outcome`; empty unless the state is ``done``.
        error: Why the last attempt failed.
    """

    target: Target
    state: State
    facts: dict[str, object]
    error: str


@dataclass(frozen=True, slots=True)
class SavedFinding:
    """A finding as stored.

    Attributes:
        name: Name of the target.
        path: Path inside the artifact.
        rule_id: Rule that fired.
        severity: Its severity.
        message: Explanation. It can identify the artifact.
        evidence: Details of the finding.
    """

    name: str
    path: str
    rule_id: str
    severity: Severity
    message: str
    evidence: dict[str, str]


def sample(targets: Iterable[Target], limit: int, seed: int) -> list[Target]:
    """Choose ``limit`` targets at random, the same ones for the same seed.

    The targets with the smallest salted hashes win. Unlike a random generator, this does not
    depend on the order of the listing. A name that is listed twice counts once.

    Example:
        >>> [target.name for target in sample([Target("a", ""), Target("b", "")], 1, seed=0)]
        ['a']
    """

    def key(target: Target) -> bytes:
        return hashlib.sha256(f"{seed}:{target.name}".encode()).digest()

    unique: dict[str, Target] = {}
    for target in targets:
        unique.setdefault(target.name, target)
    return sorted(unique.values(), key=key)[:limit]


class Store:
    """The database, opened with :func:`open_store`."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        """Use an open database that has the right schema."""
        self._connection = connection

    def add(self, source: Source, targets: Iterable[Target]) -> int:
        """Add targets, all or none; known ones stay as they are. Returns how many are new."""
        rows = [(source, t.name, t.version, json.dumps(t.listing), State.LISTED) for t in targets]
        before = self._connection.total_changes
        with self._connection:
            self._connection.executemany(
                "INSERT OR IGNORE INTO targets VALUES (?, ?, ?, ?, ?, '{}', '')", rows
            )
        return self._connection.total_changes - before

    def finish(self, source: Source, name: str, outcome: Outcome) -> None:
        """Save the result of one target."""
        rows = [
            (
                *(source, name, printable(_inner_path(finding)), finding.rule_id),
                *(finding.severity, printable(finding.message), json.dumps(finding.evidence)),
            )
            for finding in outcome.findings
        ]
        with self._connection:
            self._connection.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
            self._connection.execute(
                "UPDATE targets SET state = ?, facts = ?, error = '' WHERE source = ? AND name = ?",
                (State.DONE, json.dumps(outcome.facts), source, name),
            )

    def fail(self, source: Source, name: str, error: str) -> None:
        """Remember why a target could not be examined."""
        with self._connection:
            self._connection.execute(
                "UPDATE targets SET state = ?, error = ? WHERE source = ? AND name = ?",
                (State.FAILED, printable(error), source, name),
            )

    def records(self, source: Source) -> list[Record]:
        """All targets of a source, in the order in which they were added."""
        rows = self._connection.execute(
            "SELECT name, version, listing, state, facts, error FROM targets "
            "WHERE source = ? ORDER BY rowid",
            (source,),
        )
        return [
            Record(
                Target(name, version, json.loads(listing)), State(state), json.loads(facts), error
            )
            for name, version, listing, state, facts, error in rows
        ]

    def findings(self, source: Source) -> list[SavedFinding]:
        """All findings of a source."""
        rows = self._connection.execute(
            "SELECT name, path, rule_id, severity, message, evidence FROM findings "
            "WHERE source = ? ORDER BY rowid",
            (source,),
        )
        return [
            SavedFinding(name, path, rule_id, Severity(severity), message, json.loads(evidence))
            for name, path, rule_id, severity, message, evidence in rows
        ]


def _inner_path(finding: Finding) -> str:
    location = finding.location
    return f"{location.path}:{location.member}" if location.member else location.path


@contextmanager
def open_store(path: Path) -> Iterator[Store]:
    """Open the database, and create it if it does not exist.

    Raises:
        SweepError: The file cannot be used or is not a sweep database.
    """
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection:
            (version,) = connection.execute("PRAGMA user_version").fetchone()
            (tables,) = connection.execute("SELECT count(*) FROM sqlite_schema").fetchone()
            if version == 0 and tables == 0:
                connection.executescript(_SCHEMA)
            elif version != _SCHEMA_VERSION:
                msg = f"{path} is not a sweep database of this version"
                raise SweepError(msg)
            yield Store(connection)
    except (sqlite3.Error, OSError) as exc:
        msg = f"cannot use the sweep database {path}: {exc}"
        raise SweepError(msg) from exc


def _exit(exc: ModelSentryError) -> NoReturn:
    logger.error("%s", exc)
    raise typer.Exit(code=2) from exc


@contextmanager
def exit_on_error() -> Iterator[None]:
    """Turn an expected error into a log message and exit code 2."""
    try:
        yield
    except ModelSentryError as exc:
        _exit(exc)


def work_through(
    store: Store, source: Source, examine: Callable[[Target], Outcome], limit: int | None
) -> int:
    """Examine every target that is not done, and save each result at once.

    Args:
        store: The database.
        source: Whose targets to examine.
        examine: Examines one target.
        limit: Stop after so many targets; ``None`` examines all.

    Returns:
        How many targets failed.

    Raises:
        SweepError: Too many targets failed in a row.
    """
    pending = [r.target for r in store.records(source) if r.state is not State.DONE][:limit]
    failed = in_a_row = 0
    for number, target in enumerate(pending, start=1):
        label = f"{number}/{len(pending)} {shorten(target.name)}"
        try:
            outcome = examine(target)
        except TargetError as exc:
            store.fail(source, target.name, str(exc))
            logger.warning("%s failed: %s", label, exc)
            failed, in_a_row = failed + 1, in_a_row + 1
            if in_a_row == MAX_CONSECUTIVE_FAILURES:
                msg = f"stopped after {in_a_row} failures in a row; run again to continue"
                raise SweepError(msg) from exc
            continue
        in_a_row = 0
        store.finish(source, target.name, outcome)
        logger.info("%s: %d finding(s)", label, len(outcome.findings))
    return failed
