"""Tests for the numbers of the analysis, and a complete run of the notebook."""

import json
from collections.abc import Callable
from pathlib import Path

import nbformat
import pytest
from nbclient import NotebookClient

from modelsentry.findings import Finding, Location, Severity
from sweep import charts, stats
from sweep.store import Outcome, Record, Source, State, Store, Target, open_store

NOTEBOOK = Path(__file__).parents[1] / "sweep" / "analysis.ipynb"
READ: Callable[..., nbformat.NotebookNode] = nbformat.read  # it has no annotations
HIDDEN = "unreported-name"


def finding(rule_id: str, severity: Severity, **evidence: str) -> Finding:
    return Finding(rule_id, severity, f"about {HIDDEN}", Location(f"{HIDDEN}.bin"), evidence)


def fill(store: Store) -> None:
    """A small sweep with every kind of result."""
    files = {
        "a": ["model.safetensors", "training_args.bin"],
        "b": ["pytorch_model.bin", "model.safetensors"],
        "c": ["x.pt"],
        "d": ["x.gguf"],
        "e": [],
    }
    store.add(
        Source.HUGGING_FACE,
        [Target(f"{HIDDEN}/{name}", "", {"files": listed}) for name, listed in files.items()],
    )
    unknown = finding("MS-PKL-002", Severity.MEDIUM, **{"global": "sklearn.svm.SVC"})
    outcome = Outcome(
        {
            "scanned": [{"path": "x.pt", "size": 2048, "format": "pickle"}],
            "skipped": [{"path": "y.pt", "size": None, "reason": "too large"}],
        },
        [unknown, unknown, finding("MS-PKL-001", Severity.CRITICAL, **{"global": "os.system"})],
    )
    store.finish(Source.HUGGING_FACE, f"{HIDDEN}/c", outcome)
    store.finish(Source.HUGGING_FACE, f"{HIDDEN}/b", Outcome({}, [unknown]))
    store.fail(Source.HUGGING_FACE, f"{HIDDEN}/d", "gone")
    store.add(Source.MCP, [Target(f"npm:{HIDDEN}-{number}", "1.0.0") for number in range(6)])
    ok: dict[str, object] = {"package": "found", "install": "ok", "source": "ok"}
    facts: list[dict[str, object]] = [
        {**ok, "introspection": "ok", "description_lengths": [5, 9], "readme_unpinned": 1},
        {**ok, "introspection": "no key", "readme_pinned": 1, "readme_unpinned": 2},
        {**ok, "readme_pinned": 1},
        ok,
        {"package": "found", "install": "failed"},
        {"package": "missing"},
    ]
    for number, fact in enumerate(facts):
        store.finish(Source.MCP, f"npm:{HIDDEN}-{number}", Outcome(fact))


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "sweep.db"
    with open_store(path) as store:
        fill(store)
    return path


def test_model_numbers(database: Path) -> None:
    with open_store(database) as store:
        records = store.records(Source.HUGGING_FACE)
        findings = store.findings(Source.HUGGING_FACE)
    assert stats.adoption(records) == {
        "safetensors only": 1,
        "both": 1,
        "pickle only": 1,
        "other formats only": 1,
        "no weights": 1,
    }
    assert len(stats.done(records)) == 2
    assert [entry["reason"] for entry in stats.entries(records, "skipped")] == ["too large"]
    assert stats.unknown_imports(findings) == {"sklearn": 2}
    assert stats.artifacts_per_rule(findings) == {"MS-PKL-001": 1, "MS-PKL-002": 2}
    assert stats.artifacts_per_rule(findings, {Severity.CRITICAL}) == {"MS-PKL-001": 1}
    assert stats.flagged(Source.HUGGING_FACE, records, findings, Severity.MEDIUM) == [
        stats.Flagged("huggingface-3", Severity.CRITICAL, ("MS-PKL-001",)),
        stats.Flagged("huggingface-2", Severity.MEDIUM, ("MS-PKL-002",)),
    ]


def test_server_numbers(database: Path) -> None:
    with open_store(database) as store:
        records: list[Record] = store.records(Source.MCP)
    assert all(record.state is State.DONE for record in records)
    assert list(stats.steps(records).values()) == [6, 5, 4, 4, 1]
    assert stats.description_lengths(records) == [5, 9]
    assert stats.histogram([5, 100, 2000])["2,000 or more"] == 1
    assert list(stats.readme_pins(records).values()) == [1, 1, 1, 1]


@pytest.mark.parametrize("filled", [True, False])
def test_notebook_runs_and_names_nothing(
    filled: bool, database: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = database if filled else tmp_path / "empty.db"
    monkeypatch.setenv("MODELSENTRY_SWEEP_DB", str(path))
    notebook = READ(NOTEBOOK, as_version=4)
    resources = {"metadata": {"path": str(NOTEBOOK.parents[1])}}
    NotebookClient(notebook, timeout=120, kernel_name="python3", resources=resources).execute()
    outputs = json.dumps([cell.outputs for cell in notebook.cells if cell.cell_type == "code"])
    assert HIDDEN not in outputs
    assert ("huggingface-3" in outputs) is filled


def test_chart_escapes_and_shortens_labels() -> None:
    chart = charts.bars("A & B", {"<script>" + "x" * 40: 1200, "none": 0})
    assert ">A &amp; B<" in chart
    assert "<script>" not in chart
    assert f"&lt;script&gt;{'x' * 40}: 1,200</title>" in chart
    assert f">&lt;script&gt;{'x' * 25}…</text>" in chart
    assert charts.bars("Empty", {}).endswith("</svg>")


def test_notebook_is_committed_without_output() -> None:
    cells = json.loads(NOTEBOOK.read_text(encoding="utf-8"))["cells"]
    assert not any(cell.get("outputs") or cell.get("execution_count") for cell in cells)
