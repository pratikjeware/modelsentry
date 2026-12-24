"""AI bill of materials: valid CycloneDX with hashes, licences and findings."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.models.errors import ProvenanceError
from modelsentry.models.provenance import MAX_CARD_BYTES, Provenance, describe, parse_licenses
from modelsentry.report.cyclonedx import models_bom

runner = CliRunner()
BAD = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."
GOOD = b"\x80\x02}q\x00."


def validated(text: str) -> dict[str, Any]:
    """The parsed document, after checking it with the CycloneDX validator."""
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    assert error is None, error
    document: dict[str, Any] = json.loads(text)
    return document


def bom_of(*args: str) -> dict[str, Any]:
    run = runner.invoke(app, ["--log-level", "ERROR", "bom", *args])
    assert run.exit_code == 0, run.output
    return validated(run.stdout)


@pytest.fixture
def models(tmp_path: Path) -> Path:
    (tmp_path / "bad.pkl").write_bytes(BAD)
    (tmp_path / "good.pkl").write_bytes(GOOD)
    (tmp_path / "README.md").write_text("---\nlicense: apache-2.0\n---\n", encoding="utf-8")
    return tmp_path


def test_the_validator_rejects_wrong_documents() -> None:
    document = json.loads(models_bom([], {}))
    document["components"] = [{"type": "model"}]
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(document))


def test_models_are_listed_with_their_facts(models: Path) -> None:
    document = bom_of(str(models), "--source", "https://example.com/m")
    components = {Path(c["name"]).name: c for c in document["components"]}
    assert set(components) == {"bad.pkl", "good.pkl"}  # README.md is not a model
    good = components["good.pkl"]
    assert good["type"] == "machine-learning-model"
    assert good["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(GOOD).hexdigest()}]
    assert good["licenses"] == [{"license": {"id": "Apache-2.0", "acknowledgement": "declared"}}]
    assert good["externalReferences"] == [{"type": "distribution", "url": "https://example.com/m"}]
    assert {"name": "modelsentry:format", "value": "pickle"} in good["properties"]


def test_findings_point_at_their_model(models: Path) -> None:
    document = bom_of(str(models))
    reference = next(c["bom-ref"] for c in document["components"] if c["name"].endswith("bad.pkl"))
    found = {v["id"]: v for v in document["vulnerabilities"]}
    assert set(found) == {"MS-PKL-001", "MS-YAR-001"}
    assert found["MS-PKL-001"]["affects"] == [{"ref": reference}]
    assert found["MS-PKL-001"]["ratings"][0]["severity"] == "critical"
    assert found["MS-PKL-001"]["cwes"] == [502]


def test_a_file_named_twice_is_listed_once(models: Path) -> None:
    document = bom_of(str(models), str(models / "good.pkl"))
    assert len(document["components"]) == 2


def test_the_whole_corpus_gives_a_valid_document(built_corpus: Path) -> None:
    document = bom_of(str(built_corpus))
    assert len(document["components"]) > 100


def test_equal_findings_in_one_file_are_all_kept() -> None:
    finding = Finding("MS-PKL-001", Severity.HIGH, "same", Location("a\udcff.pkl", "m\udcff", 1))
    result = ScanResult("a\udcff.pkl", "pickle", (finding, finding))
    document = validated(models_bom([result], {"a\udcff.pkl": Provenance("0" * 64, 1)}))
    assert len(document["vulnerabilities"]) == 2


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        (("mit",), [{"license": {"id": "MIT", "acknowledgement": "declared"}}]),
        (("MIT OR Apache-2.0",), [{"expression": "MIT OR Apache-2.0"}]),
        (("llama3.1",), [{"license": {"name": "llama3.1", "acknowledgement": "declared"}}]),
        (("mit", "MIT OR Apache-2.0"), None),
    ],
)
def test_licences(declared: tuple[str, ...], expected: list[dict[str, Any]] | None) -> None:
    result = ScanResult("a", "gguf", ())
    document = validated(models_bom([result], {"a": Provenance("0" * 64, 1, declared)}))
    licenses = document["components"][0]["licenses"]
    if expected is None:
        assert len(licenses) == 2
        assert not any("expression" in entry for entry in licenses)
    else:
        for entry in licenses:
            entry.pop("acknowledgement", None)
        assert licenses == expected


@pytest.mark.parametrize(
    ("card", "licenses"),
    [
        ("# no block", ()),
        ("", ()),
        ("---\nlicense: mit\n", ()),
        ("---\n- a\n---\n", ()),
        ("---\ntags: [x]\n---\n", ()),
        ("---\nlicense: [mit, 3, mit]\n---\n", ("mit",)),
        ("---\nlicense: other\n---\n", ("other",)),
    ],
)
def test_model_cards(card: str, licenses: tuple[str, ...]) -> None:
    assert parse_licenses(card) == licenses


def test_malformed_card_is_an_error_for_the_parser_and_a_warning_for_the_command(
    models: Path,
) -> None:
    text = "---\nlicense: [mit\n---\n"
    with pytest.raises(yaml.YAMLError):
        parse_licenses(text)
    (models / "README.md").write_text(text, encoding="utf-8")
    run = runner.invoke(app, ["bom", str(models)])
    assert run.exit_code == 0
    assert "no licence read from" in run.stderr
    assert "licenses" not in json.loads(run.stdout)["components"][0]


def test_cards_are_bounded_and_links_are_not_followed(models: Path) -> None:
    card = models / "README.md"
    card.write_text("---\n" + "#" * MAX_CARD_BYTES + "\nlicense: mit\n---\n", encoding="utf-8")
    assert describe(models / "good.pkl").licenses == ()
    card.rename(models / "real.md")
    (models / "real.md").write_text("---\nlicense: mit\n---\n", encoding="utf-8")
    card.symlink_to(models / "real.md")
    assert describe(models / "good.pkl").licenses == ()


def test_a_card_that_cannot_be_read_is_a_warning(
    models: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real = Path.open

    def denied(path: Path, mode: str = "r") -> object:
        if path.name == "README.md":
            raise PermissionError(13, "Permission denied")
        return real(path, mode)

    monkeypatch.setattr(Path, "open", denied)
    assert describe(models / "good.pkl").licenses == ()
    assert "Permission denied" in caplog.text


def test_unreadable_files_are_errors(models: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ProvenanceError, match="not a regular file"):
        describe(models)

    def denied(*_: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("modelsentry.models.provenance.hashlib.file_digest", denied)
    with pytest.raises(ProvenanceError, match="Permission denied"):
        describe(models / "good.pkl")
    assert runner.invoke(app, ["bom", str(models)]).exit_code == 2
