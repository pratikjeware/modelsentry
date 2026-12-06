"""Tests for catalogue integrity, M0 acceptance counts and reproducibility."""

import hashlib
import re
from collections import Counter
from pathlib import Path

from modelsentry.corpus.build import MIN_PER_LABEL, catalogue_markdown
from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.pickles import BENIGN_OBJECTS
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


def _hash_ordered_members(value: object) -> list[object]:
    """Set members whose pickled order depends on PYTHONHASHSEED (str, bytes)."""
    if isinstance(value, set | frozenset):
        return [m for m in value if isinstance(m, str | bytes)]
    if isinstance(value, dict):
        children: list[object] = [*value.keys(), *value.values()]
    elif isinstance(value, list | tuple):
        children = list(value)
    else:
        return []
    return [m for child in children for m in _hash_ordered_members(child)]


def test_benign_objects_pickle_independently_of_the_hash_seed() -> None:
    # A set of strings pickles in hash order, which changes between processes, so the
    # corpus would no longer be byte-identical across builds (seen in CI on Linux).
    for key, value in BENIGN_OBJECTS.items():
        assert _hash_ordered_members(value) == [], key


def test_hash_ordered_members_finds_nested_string_sets() -> None:
    assert _hash_ordered_members({"a": [({"x"},)]}) == ["x"]
    assert _hash_ordered_members({"a": frozenset({1, 2})}) == []


def test_reference_page_is_up_to_date() -> None:
    page = REPO_ROOT / "docs" / "reference" / "corpus.md"
    assert page.read_text(encoding="utf-8") == catalogue_markdown(all_samples()), (
        "regenerate with: uv run modelsentry corpus catalogue --output docs/reference/corpus.md"
    )
