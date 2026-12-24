"""Tests for the database of the sweep."""

import sqlite3
from pathlib import Path

import pytest

from modelsentry.findings import Finding, Location, Severity
from sweep.store import (
    MAX_CONSECUTIVE_FAILURES,
    Outcome,
    Source,
    State,
    SweepError,
    Target,
    TargetError,
    open_store,
    sample,
    work_through,
)

HF = Source.HUGGING_FACE
FINDING = Finding(
    "MS-PKL-001",
    Severity.CRITICAL,
    "imports os.system\udcff",
    Location("m.pt", "data.pkl"),
    {"global": "os.system"},
)


def targets(count: int) -> list[Target]:
    return [Target(f"org/m{number}", "abc", {"n": number}) for number in range(count)]


def test_results_survive_reopening(tmp_path: Path) -> None:
    path = tmp_path / "new" / "sweep.db"
    with open_store(path) as store:
        assert store.add(HF, targets(2)) == 2
        assert store.add(HF, targets(3)) == 1
        assert store.add(Source.MCP, targets(1)) == 1
        store.finish(HF, "org/m0", Outcome({"files": 1}, [FINDING]))
        store.fail(HF, "org/m1", "gone")
    with open_store(path) as store:
        records = store.records(HF)
        (found,) = store.findings(HF)
        assert store.findings(Source.MCP) == []
    assert [record.state for record in records] == [State.DONE, State.FAILED, State.LISTED]
    assert (records[0].target, records[0].facts) == (targets(1)[0], {"files": 1})
    assert records[1].error == "gone"
    assert (found.name, found.path, found.severity) == ("org/m0", "m.pt:data.pkl", "critical")
    assert found.message == "imports os.system\\udcff"
    assert found.evidence == {"global": "os.system"}


def test_other_databases_are_refused(tmp_path: Path) -> None:
    other = tmp_path / "other.db"
    with sqlite3.connect(other) as connection:
        connection.execute("CREATE TABLE x (y)")
    connection.close()
    with pytest.raises(SweepError, match="not a sweep database"), open_store(other):
        pass
    (tmp_path / "text.db").write_text("no database, but long enough to be read as one" * 20)
    with pytest.raises(SweepError, match="cannot use"), open_store(tmp_path / "text.db"):
        pass


def test_sample_depends_on_the_seed_only() -> None:
    pool = targets(50)
    chosen = sample(pool, 5, seed=1)
    assert len(chosen) == 5
    assert sample(reversed(pool), 5, seed=1) == chosen
    assert sample(pool, 5, seed=2) != chosen
    assert len(sample([*pool, *pool], 60, seed=1)) == 50


def test_run_continues_where_it_stopped_and_repeats_failures(tmp_path: Path) -> None:
    seen: list[str] = []

    def examine(target: Target) -> Outcome:
        seen.append(target.name)
        if target.name == "org/m1" and len(seen) < 3:
            raise TargetError("unreachable")
        return Outcome({})

    with open_store(tmp_path / "s.db") as store:
        store.add(HF, targets(3))
        assert work_through(store, HF, examine, limit=2) == 1
        assert work_through(store, HF, examine, limit=None) == 0
        assert work_through(store, HF, examine, limit=None) == 0
    assert seen == ["org/m0", "org/m1", "org/m1", "org/m2"]


def test_run_stops_when_nothing_works(tmp_path: Path) -> None:
    def examine(_target: Target) -> Outcome:
        raise TargetError("down")

    with open_store(tmp_path / "s.db") as store:
        store.add(HF, targets(MAX_CONSECUTIVE_FAILURES + 5))
        with pytest.raises(SweepError, match="failures in a row"):
            work_through(store, HF, examine, limit=None)
        states = [record.state for record in store.records(HF)]
    assert states.count(State.FAILED) == MAX_CONSECUTIVE_FAILURES
    assert states.count(State.LISTED) == 5
