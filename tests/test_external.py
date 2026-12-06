"""Tests for the cross-check wrappers (no external tool is needed)."""

import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.models.errors import ExternalToolError
from modelsentry.models.external import (
    Comparison,
    ProcessOutput,
    ToolResult,
    Verdict,
    crosscheck,
    default_tools,
    interpret_fickling,
    interpret_modelscan,
    interpret_picklescan,
    our_verdict,
    run_process,
)
from modelsentry.report.markdown import crosscheck_markdown

PICKLESCAN_SUMMARY = (
    "----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: {i}\n"
    "Suspicious globals: {s}\nDangerous globals: {d}\n"
)


def _picklescan(dangerous: int, suspicious: int = 0, rc: int = 0) -> ProcessOutput:
    text = PICKLESCAN_SUMMARY.format(i=int(dangerous > 0), s=suspicious, d=dangerous)
    return ProcessOutput(rc, text, "")


def test_interpret_picklescan(tmp_path: Path) -> None:
    assert interpret_picklescan(_picklescan(1, rc=1), tmp_path)[0] is Verdict.MALICIOUS
    assert interpret_picklescan(_picklescan(0, 2), tmp_path) == (
        Verdict.SUSPICIOUS,
        "2 suspicious global(s)",
    )
    assert interpret_picklescan(_picklescan(0), tmp_path)[0] is Verdict.CLEAN
    with pytest.raises(ExternalToolError, match="SCAN SUMMARY"):
        interpret_picklescan(_picklescan(0, rc=2), tmp_path)
    with pytest.raises(ExternalToolError, match="boom"):
        interpret_picklescan(ProcessOutput(2, "", "boom\nmore"), tmp_path)
    with pytest.raises(ExternalToolError, match="no output"):
        interpret_picklescan(ProcessOutput(2, "", ""), tmp_path)


def _write(tmp_path: Path, name: str, document: object) -> None:
    (tmp_path / name).write_text(json.dumps(document), encoding="utf-8")


def test_interpret_modelscan(tmp_path: Path) -> None:
    ok = ProcessOutput(0, "", "")
    assert interpret_modelscan(ProcessOutput(3, "", ""), tmp_path)[0] is Verdict.NOT_SCANNED
    _write(tmp_path, "modelscan.json", {"issues": [{"severity": "CRITICAL"}], "errors": []})
    assert interpret_modelscan(ok, tmp_path) == (Verdict.MALICIOUS, "1 issue(s): CRITICAL")
    _write(tmp_path, "modelscan.json", {"issues": [{"severity": "LOW"}, "junk"]})
    assert interpret_modelscan(ok, tmp_path)[0] is Verdict.SUSPICIOUS
    _write(tmp_path, "modelscan.json", {"issues": [], "errors": []})
    assert interpret_modelscan(ok, tmp_path)[0] is Verdict.CLEAN
    _write(tmp_path, "modelscan.json", {"issues": "bad", "errors": [{"description": "x"}]})
    with pytest.raises(ExternalToolError, match="description"):
        interpret_modelscan(ok, tmp_path)
    _write(tmp_path, "modelscan.json", [1])
    with pytest.raises(ExternalToolError, match="not an object"):
        interpret_modelscan(ok, tmp_path)


def test_interpret_fickling(tmp_path: Path) -> None:
    ok = ProcessOutput(1, "", "")
    for severity, verdict in [
        ("OVERTLY_MALICIOUS", Verdict.MALICIOUS),
        ("LIKELY_UNSAFE", Verdict.MALICIOUS),
        ("SUSPICIOUS", Verdict.SUSPICIOUS),
        ("LIKELY_SAFE", Verdict.CLEAN),
    ]:
        _write(tmp_path, "fickling.json", {"severity": severity})
        assert interpret_fickling(ok, tmp_path) == (verdict, severity)
    _write(tmp_path, "fickling.json", {"severity": "NEW"})
    with pytest.raises(ExternalToolError, match="unexpected fickling severity"):
        interpret_fickling(ok, tmp_path)
    (tmp_path / "fickling.json").unlink()
    with pytest.raises(ExternalToolError, match="no JSON report \\(exit 2\\): parse error"):
        interpret_fickling(ProcessOutput(2, "parse error", ""), tmp_path)


def _result(path: str, worst: Severity | None) -> ScanResult:
    findings = () if worst is None else (Finding("X", worst, "m", Location(path)),)
    return ScanResult(path, "pickle", findings)


def test_our_verdict() -> None:
    assert our_verdict(_result("a", Severity.CRITICAL)) is Verdict.MALICIOUS
    assert our_verdict(_result("a", Severity.HIGH)) is Verdict.MALICIOUS
    assert our_verdict(_result("a", Severity.MEDIUM)) is Verdict.SUSPICIOUS
    assert our_verdict(_result("a", Severity.INFO)) is Verdict.CLEAN
    assert our_verdict(_result("a", None)) is Verdict.CLEAN


def test_tool_check_handles_failures(tmp_path: Path) -> None:
    picklescan = default_tools({})[0]
    target = tmp_path / "m.pkl"

    def missing(_argv: Sequence[str], _timeout: float) -> ProcessOutput:
        raise FileNotFoundError

    def slow(argv: Sequence[str], timeout: float) -> ProcessOutput:
        raise subprocess.TimeoutExpired(list(argv), timeout)

    def garbage(_argv: Sequence[str], _timeout: float) -> ProcessOutput:
        return ProcessOutput(2, "Traceback", "")

    assert picklescan.check(target, missing, 5).verdict is Verdict.UNAVAILABLE
    assert picklescan.check(target, slow, 5) == ToolResult(
        "picklescan", Verdict.ERROR, "timed out after 5 s"
    )
    assert picklescan.check(target, garbage, 5).detail == "Traceback"


def test_default_tool_arguments(tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def record(argv: Sequence[str], _timeout: float) -> ProcessOutput:
        seen.append(list(argv))
        return _picklescan(0)

    tools = default_tools({"modelscan": ["uvx", "modelscan==0.8.8"]})
    for tool in tools:
        tool.check(tmp_path / "m.pkl", record, 1)
    assert seen[0] == ["picklescan", "--path", str(tmp_path / "m.pkl")]
    assert seen[1][:4] == ["uvx", "modelscan==0.8.8", "scan", "-p"]
    assert seen[1][-2] == "-o"
    assert seen[2][:3] == ["fickling", "--check-safety", "--json-output"]


def test_run_process_captures_output() -> None:
    output = run_process([sys.executable, "-c", "print('hi')"], 30)
    assert output == ProcessOutput(0, "hi\n", "")


def test_crosscheck_and_disagreements(tmp_path: Path) -> None:
    def runner(argv: Sequence[str], _timeout: float) -> ProcessOutput:
        return _picklescan(1 if argv[-1].endswith("bad.pkl") else 0)

    tools = default_tools({})[:1]
    results = [_result("bad.pkl", Severity.CRITICAL), _result("odd.pkl", Severity.HIGH)]
    comparisons = crosscheck(results, tools, runner=runner, labels={"bad.pkl": "malicious"})
    assert comparisons[0].disagreements() == ()
    assert comparisons[0].expected == "malicious"
    assert [t.verdict for t in comparisons[1].disagreements()] == [Verdict.CLEAN]
    assert comparisons[1].expected is None


def test_unavailable_tools_are_not_disagreements() -> None:
    comparison = Comparison(
        "a",
        Verdict.CLEAN,
        (
            ToolResult("x", Verdict.UNAVAILABLE, ""),
            ToolResult("y", Verdict.NOT_SCANNED, ""),
            ToolResult("z", Verdict.SUSPICIOUS, ""),
        ),
    )
    assert [t.tool for t in comparison.disagreements()] == ["y"]


def test_crosscheck_markdown() -> None:
    comparisons = [
        Comparison(
            "corpus/a.pkl",
            Verdict.MALICIOUS,
            (ToolResult("t", Verdict.MALICIOUS, ""),),
            "malicious",
        ),
        Comparison(
            "corpus/b.pkl", Verdict.MALICIOUS, (ToolResult("t", Verdict.CLEAN, "a|b"),), "malicious"
        ),
        Comparison("corpus/c.pkl", Verdict.CLEAN, (ToolResult("t", Verdict.ERROR, "x"),), "benign"),
        Comparison(
            "corpus/d.pkl", Verdict.CLEAN, (ToolResult("t", Verdict.MALICIOUS, ""),), "benign"
        ),
        Comparison(
            "corpus/e.pkl", Verdict.CLEAN, (ToolResult("t", Verdict.UNAVAILABLE, ""),), "benign"
        ),
        Comparison("corpus/f.pkl", Verdict.CLEAN, (ToolResult("t", Verdict.CLEAN, ""),), "benign"),
    ]
    text = crosscheck_markdown(comparisons, ["t"], root="corpus")
    assert "| t | 1 | 1 | 1 | 1 | 1 | 1 |" in text
    assert "| modelsentry | 2/2 | 0/4 |" in text
    assert "| t | 1/2 | 1/4 |" in text
    assert "a\\|b" in text
    assert "| `b.pkl` |" in text
    clean = crosscheck_markdown([comparisons[0]], ["t"])
    assert clean.endswith("## Disagreements\n\nNone.\n")
    unlabelled = crosscheck_markdown([Comparison("x", Verdict.CLEAN, ())], [])
    assert "Ground truth" not in unlabelled
