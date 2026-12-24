"""SARIF output: valid against the OASIS schema, and safe to show."""

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.models.scanner import Scanner
from modelsentry.report.sarif import scan_sarif
from modelsentry.rules import RULES

# oasis-tcs/sarif-spec at commit d428b42f, sarif-2.1/schema/, unchanged.
SCHEMA = json.loads(
    Path(__file__).with_name("data").joinpath("sarif-schema-2.1.0.json").read_text("utf-8")
)


def sarif(*results: ScanResult) -> dict[str, Any]:
    """The parsed report, after validating it."""
    document: dict[str, Any] = json.loads(scan_sarif(results))
    jsonschema.validate(document, SCHEMA, format_checker=jsonschema.FormatChecker())
    return document


MODEL = Location("models/a.pkl")


def result(
    message: str = "m",
    severity: Severity = Severity.HIGH,
    location: Location = MODEL,
) -> ScanResult:
    """A result with one finding."""
    finding = Finding("MS-PKL-001", severity, message, location, {"global": "os.system"})
    return ScanResult(location.path, "pickle", (finding,))


def only(document: dict[str, Any]) -> dict[str, Any]:
    (entry,) = document["runs"][0]["results"]
    assert isinstance(entry, dict)
    return entry


def test_the_schema_check_rejects_wrong_documents() -> None:
    document = sarif(result())
    only(document)["level"] = "critical"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(document, SCHEMA)


def test_the_whole_corpus_gives_a_valid_report(built_corpus: Path) -> None:
    results = Scanner().scan_paths([built_corpus])
    document = sarif(*results)
    assert len(document["runs"][0]["results"]) == sum(len(r.findings) for r in results)


def test_every_rule_is_described_and_indexed() -> None:
    (run,) = sarif(result())["runs"]
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == [rule.rule_id for rule in RULES]
    assert rules[only(sarif(result()))["ruleIndex"]]["id"] == "MS-PKL-001"
    scores = {r["defaultConfiguration"]["level"]: r["properties"] for r in rules}
    assert float(scores["error"]["security-severity"]) >= 7
    # GitHub limits (checked 2026-12-24): name 255, descriptions 1024 characters.
    assert all(len(r["name"]) <= 255 and len(r["fullDescription"]["text"]) <= 1024 for r in rules)


@pytest.mark.parametrize(
    ("severity", "level"),
    [("critical", "error"), ("high", "error"), ("medium", "warning"), ("low", "note")],
)
def test_the_level_follows_the_finding_not_the_rule(severity: str, level: str) -> None:
    assert only(sarif(result(severity=Severity(severity))))["level"] == level


def test_a_position_in_a_model_has_no_line_but_a_stable_fingerprint() -> None:
    first = only(sarif(result(location=Location("models/a.pkl", "archive/data.pkl", 12))))
    moved = only(sarif(result(location=Location("models/a.pkl", "archive/data.pkl", 99))))
    other = only(sarif(result(location=Location("models/a.pkl", "archive/other.pkl", 12))))
    place = first["locations"][0]
    assert place["physicalLocation"] == {"artifactLocation": {"uri": "models/a.pkl"}}
    assert place["logicalLocations"] == [{"fullyQualifiedName": "archive/data.pkl@12"}]
    assert "archive/data.pkl@12" in first["message"]["text"]
    assert first["partialFingerprints"] == moved["partialFingerprints"]
    assert first["partialFingerprints"] != other["partialFingerprints"]


def test_a_line_is_passed_on_and_github_computes_the_fingerprint() -> None:
    entry = only(sarif(result(location=Location("server.py", line=9))))
    assert entry["locations"][0]["physicalLocation"]["region"] == {"startLine": 9}
    assert "partialFingerprints" not in entry


@pytest.mark.parametrize(
    ("path", "uri"),
    [
        ("./a b/100%#1?.pkl", "a%20b/100%25%231%3F.pkl"),
        ("/srv/ä.pkl", "file:///srv/%C3%A4.pkl"),
        ("bad\udcff.pkl", "bad%FF.pkl"),
    ],
)
def test_paths_become_uris(path: str, uri: str) -> None:
    entry = only(sarif(result(location=Location(path))))
    assert entry["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri


def test_quoted_text_cannot_add_a_link() -> None:
    text = only(sarif(result("imports [click](https://example.com)")))["message"]["text"]
    assert "](" not in text
    assert "click" in text


def test_the_command_writes_sarif_and_still_fails(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pkl"
    bad.write_bytes(b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R.")
    report = tmp_path / "report.sarif"
    run = CliRunner().invoke(app, ["scan", str(bad), "--format", "sarif", "--output", str(report)])
    assert run.exit_code == 1
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["runs"][0]["results"][0]["ruleId"] == "MS-PKL-001"
