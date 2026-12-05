"""Tests for catalogue integrity, M0 acceptance counts and reproducibility."""

import hashlib
import re
from collections import Counter
from pathlib import Path

from modelsentry.corpus.build import MIN_PER_LABEL, catalogue_markdown
from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.samples import ArtifactFormat, Label, Severity

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_acceptance_counts() -> None:
    counts = Counter(sample.label for sample in all_samples())
    assert counts[Label.MALICIOUS] >= MIN_PER_LABEL
    assert counts[Label.BENIGN] >= MIN_PER_LABEL


def test_ids_paths_and_contents_are_unique() -> None:
    samples = all_samples()
    assert len({s.sample_id for s in samples}) == len(samples)
    assert len({s.relative_path for s in samples}) == len(samples)
    digests = {hashlib.sha256(s.build()).hexdigest() for s in samples}
    assert len(digests) == len(samples), "duplicate artifacts would inflate the counts"


def test_id_format_and_label_prefix() -> None:
    pattern = re.compile(r"^(MAL|BEN)-[A-Z0-9]+-\d{3}$")
    for sample in all_samples():
        assert pattern.match(sample.sample_id), sample.sample_id
        expected_prefix = "MAL" if sample.label is Label.MALICIOUS else "BEN"
        assert sample.sample_id.startswith(expected_prefix)


def test_label_follows_expected_severity() -> None:
    for sample in all_samples():
        assert (sample.label is Label.BENIGN) == (sample.expected_severity is Severity.NONE)


def test_every_format_has_malicious_and_benign_samples() -> None:
    present = {(s.artifact_format, s.label) for s in all_samples()}
    for artifact_format in ArtifactFormat:
        assert (artifact_format, Label.MALICIOUS) in present
        assert (artifact_format, Label.BENIGN) in present


def test_builds_are_reproducible() -> None:
    first = [s.build() for s in all_samples()]
    second = [s.build() for s in all_samples()]
    assert first == second


def test_reference_page_is_up_to_date() -> None:
    page = REPO_ROOT / "docs" / "reference" / "corpus.md"
    assert page.read_text(encoding="utf-8") == catalogue_markdown(all_samples()), (
        "regenerate with: uv run modelsentry corpus catalogue --output docs/reference/corpus.md"
    )
