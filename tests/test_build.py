"""Tests for writing the corpus and verifying it against labels.csv."""

import csv
import io
import shutil
from pathlib import Path

import pytest

from modelsentry.corpus import build
from modelsentry.corpus.build import (
    LABEL_COLUMNS,
    LABELS_FILE,
    CorpusSummary,
    build_corpus,
    read_labels,
    verify_corpus,
)
from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.errors import CorpusError, CorpusVerificationError
from modelsentry.corpus.samples import Label


@pytest.fixture
def corpus(tmp_path: Path, built_corpus: Path) -> Path:
    """A private, mutable copy of the built corpus."""
    target = tmp_path / "corpus"
    shutil.copytree(built_corpus, target)
    return target


def _rewrite_labels(corpus: Path, edit: dict[str, str], row_index: int = 0) -> None:
    path = corpus / LABELS_FILE
    rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))))
    rows[row_index].update(edit)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=LABEL_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    path.write_text(buffer.getvalue(), encoding="utf-8")


def test_build_then_verify(built_corpus: Path) -> None:
    summary = verify_corpus(built_corpus)
    assert summary.by_label[Label.MALICIOUS] >= build.MIN_PER_LABEL
    assert summary.by_label[Label.BENIGN] >= build.MIN_PER_LABEL
    assert len(read_labels(built_corpus)) == len(all_samples())


def test_build_refuses_non_empty_directory(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("user data", encoding="utf-8")
    with pytest.raises(CorpusError, match="not empty"):
        build_corpus(all_samples()[:1], tmp_path, force=False)


def test_build_force_overwrites_and_keeps_unrelated_files(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("user data", encoding="utf-8")
    rows = build_corpus(all_samples()[:2], tmp_path, force=True)
    assert len(rows) == 2
    assert (tmp_path / "keep.txt").read_text(encoding="utf-8") == "user data"
    with pytest.raises(CorpusVerificationError, match=r"unlabelled file: keep\.txt"):
        verify_corpus(tmp_path, min_per_label=0)


def test_build_into_new_nested_directory(tmp_path: Path) -> None:
    rows = build_corpus(all_samples()[:1], tmp_path / "a" / "b", force=False)
    assert (tmp_path / "a" / "b" / rows[0].path).is_file()


def test_detects_modified_artifact(corpus: Path) -> None:
    row = read_labels(corpus)[0]
    target = corpus / row.path
    target.write_bytes(b"X" + target.read_bytes()[1:])
    with pytest.raises(CorpusVerificationError, match="sha256 mismatch"):
        verify_corpus(corpus)


def test_detects_size_change(corpus: Path) -> None:
    row = read_labels(corpus)[0]
    (corpus / row.path).write_bytes(b"short")
    with pytest.raises(CorpusVerificationError, match="size 5 != labelled"):
        verify_corpus(corpus)


def test_detects_missing_artifact(corpus: Path) -> None:
    row = read_labels(corpus)[0]
    (corpus / row.path).unlink()
    with pytest.raises(CorpusVerificationError, match="missing or not a regular file"):
        verify_corpus(corpus)


def test_detects_symlinked_artifact(corpus: Path) -> None:
    rows = read_labels(corpus)
    target = corpus / rows[0].path
    target.unlink()
    target.symlink_to(corpus / rows[1].path)  # Points inside the corpus root.
    with pytest.raises(CorpusVerificationError, match="missing or not a regular file"):
        verify_corpus(corpus)


def test_detects_symlink_leaving_the_corpus(corpus: Path, tmp_path: Path) -> None:
    row = read_labels(corpus)[0]
    target = corpus / row.path
    outside = tmp_path / "outside.bin"
    outside.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(CorpusVerificationError, match="escapes the corpus root"):
        verify_corpus(corpus)


def test_detects_unlabelled_file_and_symlink(corpus: Path) -> None:
    (corpus / "malicious" / "extra.pkl").write_bytes(b"x")
    (corpus / "link").symlink_to(corpus / LABELS_FILE)
    with pytest.raises(CorpusVerificationError) as excinfo:
        verify_corpus(corpus)
    assert "unlabelled file: malicious/extra.pkl" in str(excinfo.value)
    assert "unlabelled file: link" in str(excinfo.value)


@pytest.mark.parametrize("bad_path", ["../escape.pkl", "/etc/passwd", "a\\b.pkl", ""])
def test_rejects_unsafe_paths(corpus: Path, bad_path: str) -> None:
    _rewrite_labels(corpus, {"path": bad_path})
    with pytest.raises(CorpusVerificationError, match="unsafe corpus path"):
        verify_corpus(corpus)


def test_rejects_path_escaping_through_symlinked_directory(corpus: Path, tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (corpus / "escape").symlink_to(outside, target_is_directory=True)
    _rewrite_labels(corpus, {"path": "escape/file.pkl"})
    with pytest.raises(CorpusVerificationError, match="escapes the corpus root"):
        verify_corpus(corpus)


def test_reports_all_problems_at_once(corpus: Path) -> None:
    rows = read_labels(corpus)
    (corpus / rows[0].path).unlink()
    (corpus / rows[1].path).write_bytes(b"")
    with pytest.raises(CorpusVerificationError) as excinfo:
        verify_corpus(corpus)
    assert rows[0].sample_id in str(excinfo.value)
    assert rows[1].sample_id in str(excinfo.value)


def test_detects_duplicate_ids_and_paths(corpus: Path) -> None:
    first = read_labels(corpus)[0]
    _rewrite_labels(corpus, {"sample_id": first.sample_id, "path": first.path}, row_index=1)
    with pytest.raises(CorpusVerificationError) as excinfo:
        verify_corpus(corpus)
    assert f"duplicate sample_id: {first.sample_id}" in str(excinfo.value)
    assert f"duplicate path: {first.path}" in str(excinfo.value)


def test_enforces_minimum_per_label(built_corpus: Path) -> None:
    with pytest.raises(CorpusVerificationError, match="at least 10000 required"):
        verify_corpus(built_corpus, min_per_label=10_000)


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        ({"label": "evil"}, "line 2"),
        ({"format": "exe"}, "line 2"),
        ({"expected_severity": "extreme"}, "line 2"),
        ({"size_bytes": "many"}, "line 2"),
        ({"sha256": "abc"}, "64 hex characters"),
        ({"sha256": "z" * 64}, "64 hex characters"),
        ({"expected_severity": "none"}, "severity 'none'"),
    ],
)
def test_rejects_malformed_rows(corpus: Path, edit: dict[str, str], message: str) -> None:
    _rewrite_labels(corpus, edit)  # Row 0 is malicious.
    with pytest.raises(CorpusVerificationError, match=message):
        verify_corpus(corpus)


def test_rejects_missing_labels(tmp_path: Path) -> None:
    with pytest.raises(CorpusVerificationError, match="corpus build"):
        verify_corpus(tmp_path)


def test_rejects_wrong_header(corpus: Path) -> None:
    (corpus / LABELS_FILE).write_text("id,path\n", encoding="utf-8")
    with pytest.raises(CorpusVerificationError, match="header must be"):
        verify_corpus(corpus)


def test_rejects_oversized_labels(corpus: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(build, "MAX_LABELS_BYTES", 10)
    with pytest.raises(CorpusVerificationError, match="exceeds 10 bytes"):
        verify_corpus(corpus)


def test_rejects_oversized_artifact(corpus: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(build, "MAX_ARTIFACT_BYTES", 1)
    with pytest.raises(CorpusVerificationError, match="exceeds 1 bytes"):
        verify_corpus(corpus)


def test_summary_counts_every_label() -> None:
    summary = CorpusSummary.from_rows([])
    assert summary.by_label == {Label.MALICIOUS: 0, Label.BENIGN: 0}
    assert summary.by_format == {}
