"""Tests for the Semgrep wrapper, with canned reports. CI runs the real Semgrep."""

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.findings import ScanResult, Severity
from modelsentry.mcp import static_source
from modelsentry.mcp.errors import SourceScanError
from modelsentry.mcp.static_source import scan_source
from modelsentry.models.external import ProcessOutput
from modelsentry.rules import RULES_BY_ID

RULE_FILES = sorted((Path(static_source.__file__).parent / "semgrep").glob("*.yaml"))


def scan(directory: Path, report: object, returncode: int = 0) -> ScanResult:
    def runner(_argv: Sequence[str], _timeout: float) -> ProcessOutput:
        return ProcessOutput(returncode, json.dumps(report), "first\nlast line")

    return scan_source(directory, ["semgrep"], 10, runner)


def test_every_semgrep_rule_names_a_finding_and_agrees_on_severity() -> None:
    severities = {Severity.HIGH: "ERROR", Severity.MEDIUM: "WARNING"}
    seen = set()
    for path in RULE_FILES:
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
            finding = RULES_BY_ID[rule["metadata"]["finding"]]
            assert rule["severity"] == severities[finding.severity]
            seen.add((path.stem, finding.rule_id))
    expected = {f"MCP-SRC-00{number}" for number in range(1, 5)}
    assert seen == {(stem, rule) for stem in ("mcp-node", "mcp-python") for rule in expected}


def test_matches_become_findings(tmp_path: Path) -> None:
    match = {
        "path": f"{tmp_path.resolve()}/src/a.js",
        "start": {"line": 3},
        "extra": {"message": "bad", "metadata": {"finding": "MCP-SRC-001"}},
    }
    result = scan(tmp_path, {"results": [match]})
    (finding,) = result.findings
    assert result.artifact_format == "mcp-source"
    assert (finding.rule_id, finding.severity) == ("MCP-SRC-001", Severity.HIGH)
    assert finding.message == "src/a.js line 3: bad"
    assert str(finding.location) == f"{tmp_path}/src/a.js:3"


def test_unsearched_files_are_reported(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    report = {
        "paths": {
            "skipped": [
                {"path": f"{root}/big.js", "reason": "exceeded_size_limit"},
                {"path": f"{root}/logo.png", "reason": "exceeded_size_limit"},
                {"path": f"{root}/odd.ts", "reason": "analysis_failed_parser_or_internal_error"},
            ]
        },
        "errors": [
            {"type": "Timeout", "path": f"{root}/slow.js"},
            {"type": "Timeout", "path": f"{root}/slow.js"},
            {"type": ["PartialParsing", []], "path": f"{root}/odd.ts"},
        ],
    }
    messages = [(f.severity, f.message) for f in scan(tmp_path, report).findings]
    assert messages == [
        (Severity.HIGH, "big.js was skipped (exceeded_size_limit)"),
        (Severity.LOW, "odd.ts was searched except for lines that could not be parsed"),
        (Severity.HIGH, "slow.js was not fully searched (Timeout)"),
    ]


def test_failures(tmp_path: Path) -> None:
    with pytest.raises(SourceScanError, match=r"failed \(exit 2\): last line"):
        scan(tmp_path, {}, returncode=2)
    with pytest.raises(SourceScanError, match=r"failed \(exit 0\)"):
        scan(tmp_path, [])
    broken = ProcessOutput(0, "not json", "")
    with pytest.raises(SourceScanError, match="no output"):
        scan_source(tmp_path, ["semgrep"], 10, lambda _a, _t: broken)

    def slow(argv: Sequence[str], timeout: float) -> ProcessOutput:
        raise subprocess.TimeoutExpired(list(argv), timeout)

    with pytest.raises(SourceScanError, match="within 10 seconds"):
        scan_source(tmp_path, ["semgrep"], 10, slow)
    with pytest.raises(SourceScanError, match="no-such-semgrep not found"):
        scan_source(tmp_path, ["no-such-semgrep"], 10)


def test_command_ignores_the_projects_own_exclusions(tmp_path: Path) -> None:
    seen: list[str] = []

    def runner(argv: Sequence[str], _timeout: float) -> ProcessOutput:
        seen.extend(argv)
        return ProcessOutput(0, "{}", "")

    assert scan_source(tmp_path, ["uvx", "semgrep"], 10, runner).findings == ()
    assert seen[:3] == ["uvx", "semgrep", "scan"]
    assert seen[-1] == str(tmp_path.resolve())
    hiding = {"--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files"}
    assert hiding <= set(seen)


def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_SEMGREP_COMMAND", '["no-such-semgrep"]')
    result = CliRunner().invoke(app, ["mcp", "source", str(tmp_path)])
    assert result.exit_code == 2
    assert "not found: install Semgrep" in result.output
    fake = tmp_path / "semgrep.py"
    fake.write_text("print('{}')", encoding="utf-8")
    monkeypatch.setenv("MODELSENTRY_SEMGREP_COMMAND", json.dumps(["python3", str(fake)]))
    assert CliRunner().invoke(app, ["mcp", "source", str(tmp_path)]).exit_code == 0
