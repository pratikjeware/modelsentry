"""Tests for the corpus evaluation (the M1 and M2 acceptance gate)."""

from pathlib import Path

import pytest

from modelsentry.corpus.errors import CorpusVerificationError
from modelsentry.corpus.samples import ArtifactFormat, Label
from modelsentry.evaluate import (
    ALL_FORMATS,
    PICKLE_FORMATS,
    Evaluation,
    SampleOutcome,
    evaluate_corpus,
)
from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.models.scanner import Scanner


@pytest.mark.parametrize("scanner", [Scanner(), Scanner(signatures=None)], ids=["yara", "no-yara"])
def test_gate_passes_on_the_corpus(built_corpus: Path, scanner: Scanner) -> None:
    """The analyzers must pass on their own: YARA may not cover up a miss."""
    evaluation = evaluate_corpus(built_corpus, scanner)
    assert evaluation.scope == ALL_FORMATS
    assert evaluation.passed
    assert evaluation.recall == 1.0
    assert evaluation.false_positive_rate == 0.0
    assert len(evaluation.in_scope_malicious) == 79
    assert len(evaluation.benign) == 56
    assert evaluation.missed == ()
    assert evaluation.false_positives == ()


def test_every_malicious_pickle_is_critical(built_corpus: Path) -> None:
    evaluation = evaluate_corpus(built_corpus, Scanner(signatures=None), PICKLE_FORMATS)
    assert len(evaluation.in_scope_malicious) == 56
    for outcome in evaluation.in_scope_malicious:
        assert outcome.detected, outcome.sample_id
        assert outcome.result.max_severity is Severity.CRITICAL


def test_tampered_corpus_is_rejected(built_corpus: Path, tmp_path: Path) -> None:
    copy = tmp_path / "corpus"
    copy.mkdir()
    (copy / "labels.csv").write_bytes((built_corpus / "labels.csv").read_bytes())
    with pytest.raises(CorpusVerificationError):
        evaluate_corpus(copy, Scanner())


def _outcome(label: Label, fmt: ArtifactFormat, worst: Severity | None) -> SampleOutcome:
    findings = () if worst is None else (Finding("X", worst, "m", Location("p")),)
    expected = Severity.CRITICAL if label is Label.MALICIOUS else None
    return SampleOutcome("ID", label, fmt, expected, ScanResult("p", str(fmt), findings))


def test_metrics_count_misses_and_false_positives() -> None:
    evaluation = Evaluation(
        (
            _outcome(Label.MALICIOUS, ArtifactFormat.PICKLE, Severity.CRITICAL),
            _outcome(Label.MALICIOUS, ArtifactFormat.PICKLE, Severity.HIGH),
            _outcome(Label.MALICIOUS, ArtifactFormat.GGUF, None),  # out of scope
            _outcome(Label.BENIGN, ArtifactFormat.PICKLE, Severity.HIGH),
            _outcome(Label.BENIGN, ArtifactFormat.GGUF, Severity.MEDIUM),
            _outcome(Label.BENIGN, ArtifactFormat.NUMPY, None),
        ),
        PICKLE_FORMATS,
    )
    assert evaluation.recall == 0.5
    assert len(evaluation.missed) == 1
    assert len(evaluation.false_positives) == 1
    assert evaluation.false_positive_rate == pytest.approx(1 / 3)
    assert not evaluation.passed


def test_empty_evaluation() -> None:
    evaluation = Evaluation((), PICKLE_FORMATS)
    assert (evaluation.recall, evaluation.false_positive_rate, evaluation.passed) == (
        1.0,
        0.0,
        True,
    )
