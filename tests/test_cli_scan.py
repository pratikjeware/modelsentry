"""Tests for the scan, evaluate, crosscheck and rules commands."""

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.rules import RULES

runner = CliRunner()
OS_SYSTEM_P2 = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."
UNKNOWN_P2 = b"\x80\x02cmylib\nModel\n."

# Stands in for picklescan, modelscan and fickling: flags files containing "system".
FAKE_TOOL = """
import json, pathlib, sys
args = sys.argv[1:]
tool = args.pop(0)
target = pathlib.Path(args[-1] if tool != "modelscan" else args[args.index("-p") + 1])
bad = b"system" in target.read_bytes()
if tool == "picklescan":
    print(f"Suspicious globals: 0\\nDangerous globals: {int(bad)}")
    sys.exit(int(bad))
out = pathlib.Path(args[args.index("-o" if tool == "modelscan" else "--json-output") + 1])
if tool == "modelscan":
    issues = [{"severity": "CRITICAL"}] if bad else []
    out.write_text(json.dumps({"issues": issues, "errors": []}))
else:
    out.write_text(json.dumps({"severity": "OVERTLY_MALICIOUS" if bad else "LIKELY_SAFE"}))
"""


@pytest.fixture
def models(tmp_path: Path) -> Path:
    directory = tmp_path / "models"
    directory.mkdir()
    (directory / "bad.pkl").write_bytes(OS_SYSTEM_P2)
    (directory / "custom.pkl").write_bytes(UNKNOWN_P2)
    (directory / "notes.txt").write_bytes(b"plain text")
    return directory


def test_scan_table_and_exit_codes(models: Path) -> None:
    result = runner.invoke(app, ["scan", str(models)])
    assert result.exit_code == 1
    assert "MS-PKL-001" in result.output
    assert "MS-PKL-002" in result.output
    assert "finding(s) at or above high" in result.output
    clean = runner.invoke(app, ["scan", str(models / "custom.pkl")])
    assert clean.exit_code == 0, clean.output
    strict = runner.invoke(app, ["scan", "--fail-on", "medium", str(models / "custom.pkl")])
    assert strict.exit_code == 1


def test_scan_clean_file_is_listed(tmp_path: Path) -> None:
    path = tmp_path / "ok.pkl"
    path.write_bytes(b"\x80\x02}q\x00.")
    result = runner.invoke(app, ["scan", str(path)])
    assert result.exit_code == 0
    assert "no findings" in result.output


def test_scan_json_report(models: Path, tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    result = runner.invoke(app, ["scan", "--format", "json", "--output", str(report), str(models)])
    assert result.exit_code == 1
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    by_name = {Path(r["path"]).name: r for r in document["results"]}
    assert by_name["bad.pkl"]["max_severity"] == "critical"
    assert by_name["bad.pkl"]["findings"][0]["location"]["offset"] == 2
    assert by_name["notes.txt"]["findings"][0]["rule_id"] == "MS-FMT-001"


def test_scan_table_to_file(models: Path, tmp_path: Path) -> None:
    report = tmp_path / "report.txt"
    runner.invoke(app, ["scan", "--output", str(report), str(models / "bad.pkl")])
    assert "MS-PKL-001" in report.read_text(encoding="utf-8")


def test_scan_rejects_missing_paths_and_bad_format(tmp_path: Path) -> None:
    assert runner.invoke(app, ["scan", str(tmp_path / "missing")]).exit_code == 2
    assert runner.invoke(app, ["scan", "--format", "xml", str(tmp_path)]).exit_code == 2


def test_custom_policy(models: Path, tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndeny: [{module: mylib, names: '*'}]\n", encoding="utf-8")
    result = runner.invoke(app, ["--policy", str(policy), "scan", str(models / "custom.pkl")])
    assert result.exit_code == 1
    assert "MS-PKL-001" in result.output


def test_invalid_policy_is_a_configuration_error(models: Path, tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 7\n", encoding="utf-8")
    result = runner.invoke(app, ["--policy", str(policy), "scan", str(models)])
    assert result.exit_code == 2
    assert "version: 1" in result.output


def test_policy_from_environment(
    models: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\nallow: [{module: mylib, names: [Model]}]\n", encoding="utf-8")
    monkeypatch.setenv("MODELSENTRY_PICKLE_POLICY", str(policy))
    result = runner.invoke(app, ["scan", "--fail-on", "medium", str(models / "custom.pkl")])
    assert result.exit_code == 0, result.output


def test_limits_from_environment(models: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_MAX_OPCODES", "1")
    result = runner.invoke(app, ["scan", "--format", "json", str(models / "custom.pkl")])
    assert "MS-SCAN-001" in result.output
    assert result.exit_code == 1


def test_evaluate_passes_on_corpus(built_corpus: Path) -> None:
    result = runner.invoke(app, ["evaluate", "--dir", str(built_corpus)])
    assert result.exit_code == 0, result.output
    assert "79/79" in result.output
    assert "PASS" in result.output


def test_evaluate_fails_with_weakened_policy(built_corpus: Path, tmp_path: Path) -> None:
    policy = tmp_path / "allow-all.yaml"
    policy.write_text(
        "version: 1\nreplace_built_in: true\nallow: [{module: os, names: [system]}]\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["--policy", str(policy), "evaluate", "--dir", str(built_corpus)])
    assert result.exit_code == 1
    assert "FAIL" in result.output
    assert "missed MAL-PKL-041" in result.output  # webbrowser.open: no YARA rule covers it


def test_evaluate_reports_false_positives(built_corpus: Path, tmp_path: Path) -> None:
    policy = tmp_path / "paranoid.yaml"
    policy.write_text("version: 1\ndeny: [{module: collections, names: '*'}]\n", encoding="utf-8")
    result = runner.invoke(app, ["--policy", str(policy), "evaluate", "--dir", str(built_corpus)])
    assert result.exit_code == 1
    assert "false positive BEN-" in result.output


def test_evaluate_rejects_missing_corpus(tmp_path: Path) -> None:
    result = runner.invoke(app, ["evaluate", "--dir", str(tmp_path)])
    assert result.exit_code == 2
    assert "corpus build" in result.output


def _fake_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "fake_tool.py"
    script.write_text(FAKE_TOOL, encoding="utf-8")
    for tool in ("picklescan", "modelscan", "fickling"):
        command = json.dumps([sys.executable, str(script), tool])
        monkeypatch.setenv(f"MODELSENTRY_{tool.upper()}_COMMAND", command)


def test_crosscheck_paths_with_fake_tools(
    models: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_tools(tmp_path, monkeypatch)
    report = tmp_path / "crosscheck.md"
    result = runner.invoke(app, ["crosscheck", str(models), "--output", str(report)])
    assert result.exit_code == 0, result.output
    text = report.read_text(encoding="utf-8")
    assert "2 files." in text  # notes.txt is not pickle-based and is skipped
    assert "| picklescan | 1 | 1 | 0 | 0 | 0 | 0 |" in text
    assert "None." in text


def test_crosscheck_corpus_and_tool_selection(
    built_corpus: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_tools(tmp_path, monkeypatch)
    result = runner.invoke(app, ["crosscheck", "--corpus", str(built_corpus), "--tool", "fickling"])
    assert "90 files." in result.output
    assert "| modelsentry | 56/56 | 0/34 |" in result.output
    assert "picklescan" not in result.output
    # The fake tool misses samples whose payload is not called "system": disagreements.
    assert result.exit_code == 1
    assert "malicious/pickle/" in result.output


def test_crosscheck_rejects_unknown_tool_and_missing_corpus(tmp_path: Path) -> None:
    unknown = runner.invoke(app, ["crosscheck", str(tmp_path), "--tool", "clamav"])
    assert unknown.exit_code == 2
    missing = runner.invoke(app, ["crosscheck", "--corpus", str(tmp_path)])
    assert missing.exit_code == 2


def test_crosscheck_reports_unavailable_tools(
    models: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODELSENTRY_PICKLESCAN_COMMAND", '["modelsentry-no-such-tool"]')
    result = runner.invoke(app, ["crosscheck", str(models / "bad.pkl"), "--tool", "picklescan"])
    assert result.exit_code == 0
    assert "| picklescan | 0 | 0 | 0 | 0 | 0 | 1 |" in result.output


def test_rules_list_and_docs(tmp_path: Path) -> None:
    listing = runner.invoke(app, ["rules", "list"])
    assert listing.exit_code == 0
    assert all(rule.rule_id in listing.output for rule in RULES)
    out = tmp_path / "findings"
    assert runner.invoke(app, ["rules", "docs", "--out-dir", str(out)]).exit_code == 0
    assert len(list(out.glob("*.md"))) == len(RULES) + 1


def test_scan_help_has_example() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "Usage example" in result.output
