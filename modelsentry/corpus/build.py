"""Write the corpus to disk with ``labels.csv`` and verify an existing corpus.

``labels.csv`` is the contract between the corpus and every evaluation: one row per
artifact with its path, SHA-256, size, label, format, technique and the minimum
severity a correct scanner must report. :func:`verify_corpus` treats the CSV and
the directory as untrusted input: it bounds file sizes, rejects absolute or
escaping paths and symlinks, and reports every problem it finds at once.
"""

import csv
import hashlib
import io
import logging
from collections import Counter
from collections.abc import Iterable
from dataclasses import astuple, dataclass, fields
from pathlib import Path, PurePosixPath

from modelsentry.corpus.errors import CorpusError, CorpusVerificationError
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample, Severity

LABELS_FILE = "labels.csv"
MIN_PER_LABEL = 40
"""M0 acceptance criterion: at least this many malicious and benign artifacts."""
MAX_LABELS_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
_SHA256_HEX_LENGTH = 64

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class LabelRow:
    """One row of ``labels.csv``.

    Attributes:
        sample_id: Stable sample identifier.
        path: POSIX path relative to the corpus root.
        sha256: Hex SHA-256 of the artifact bytes.
        size_bytes: Artifact size in bytes.
        label: ``malicious`` or ``benign``.
        format: Artifact format (see :class:`ArtifactFormat`).
        technique: Attack technique or benign pattern.
        expected_severity: Minimum severity a correct scanner must report.
        description: Human-readable description.
    """

    sample_id: str
    path: str
    sha256: str
    size_bytes: int
    label: Label
    format: ArtifactFormat
    technique: str
    expected_severity: Severity
    description: str

    @classmethod
    def from_sample(cls, sample: Sample, data: bytes) -> "LabelRow":
        """Create the row describing ``sample`` whose built bytes are ``data``."""
        return cls(
            sample_id=sample.sample_id,
            path=sample.relative_path,
            sha256=hashlib.sha256(data).hexdigest(),
            size_bytes=len(data),
            label=sample.label,
            format=sample.artifact_format,
            technique=sample.technique,
            expected_severity=sample.expected_severity,
            description=sample.description,
        )


LABEL_COLUMNS = tuple(field.name for field in fields(LabelRow))


@dataclass(frozen=True, slots=True)
class CorpusSummary:
    """Counts describing a built or verified corpus.

    Attributes:
        by_label: Number of artifacts per label.
        by_format: Number of artifacts per ``(label, format)`` pair.
    """

    by_label: dict[Label, int]
    by_format: dict[tuple[Label, ArtifactFormat], int]

    @classmethod
    def from_rows(cls, rows: Iterable[LabelRow]) -> "CorpusSummary":
        """Summarise label rows."""
        row_list = list(rows)
        by_label = Counter(row.label for row in row_list)
        by_format = Counter((row.label, row.format) for row in row_list)
        return cls(
            by_label={label: by_label.get(label, 0) for label in Label},
            by_format=dict(sorted(by_format.items())),
        )


def build_corpus(samples: Iterable[Sample], out_dir: Path, *, force: bool) -> list[LabelRow]:
    """Build every sample into ``out_dir`` and write ``labels.csv``.

    Args:
        samples: Samples to build, in order.
        out_dir: Destination directory; created if missing.
        force: Allow writing into a non-empty directory (existing corpus files are
            overwritten; unrelated files are left alone and will fail verification).

    Returns:
        The label rows written to ``labels.csv``.

    Raises:
        CorpusError: If ``out_dir`` is not empty and ``force`` is false, or a sample
            path would escape ``out_dir``.
    """
    if out_dir.exists() and any(out_dir.iterdir()) and not force:
        msg = f"{out_dir} is not empty; pass --force to overwrite the corpus in place"
        raise CorpusError(msg)
    root = out_dir.resolve()
    rows: list[LabelRow] = []
    for sample in samples:
        data = sample.build()
        target = _safe_join(root, sample.relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        rows.append(LabelRow.from_sample(sample, data))
        logger.debug("wrote sample", extra={"sample_id": sample.sample_id, "path": str(target)})
    (root / LABELS_FILE).write_text(labels_csv(rows), encoding="utf-8")
    logger.info("corpus built", extra={"artifacts": len(rows), "out_dir": str(root)})
    return rows


def labels_csv(rows: Iterable[LabelRow]) -> str:
    """Serialise label rows as CSV text with a header row."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(LABEL_COLUMNS)
    writer.writerows(astuple(row) for row in rows)
    return buffer.getvalue()


def read_labels(corpus_dir: Path) -> list[LabelRow]:
    """Parse and validate ``labels.csv`` in ``corpus_dir``.

    Raises:
        CorpusVerificationError: If the file is missing, too large or malformed.
    """
    path = corpus_dir / LABELS_FILE
    if not path.is_file() or path.is_symlink():
        msg = f"{path} is missing or not a regular file; run `modelsentry corpus build` first"
        raise CorpusVerificationError(msg)
    if path.stat().st_size > MAX_LABELS_BYTES:
        msg = f"{path} exceeds {MAX_LABELS_BYTES} bytes"
        raise CorpusVerificationError(msg)
    reader = csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))
    if tuple(reader.fieldnames or ()) != LABEL_COLUMNS:
        msg = f"{path} header must be {','.join(LABEL_COLUMNS)}"
        raise CorpusVerificationError(msg)
    return [_parse_row(record, line) for line, record in enumerate(reader, start=2)]


def _parse_row(record: dict[str, str], line: int) -> LabelRow:
    try:
        row = LabelRow(
            sample_id=record["sample_id"],
            path=record["path"],
            sha256=record["sha256"].lower(),
            size_bytes=int(record["size_bytes"]),
            label=Label(record["label"]),
            format=ArtifactFormat(record["format"]),
            technique=record["technique"],
            expected_severity=Severity(record["expected_severity"]),
            description=record["description"],
        )
    except (ValueError, TypeError) as exc:
        msg = f"{LABELS_FILE} line {line}: {exc}"
        raise CorpusVerificationError(msg) from exc
    if len(row.sha256) != _SHA256_HEX_LENGTH or not _is_hex(row.sha256):
        msg = f"{LABELS_FILE} line {line}: sha256 must be 64 hex characters"
        raise CorpusVerificationError(msg)
    if (row.label is Label.BENIGN) != (row.expected_severity is Severity.NONE):
        msg = f"{LABELS_FILE} line {line}: benign rows (and only they) use severity 'none'"
        raise CorpusVerificationError(msg)
    return row


def _is_hex(text: str) -> bool:
    return all(char in "0123456789abcdef" for char in text)


def verify_corpus(corpus_dir: Path, *, min_per_label: int = MIN_PER_LABEL) -> CorpusSummary:
    """Check that ``corpus_dir`` matches its ``labels.csv`` exactly.

    Verifies every artifact's presence, type, size and SHA-256, rejects duplicate
    IDs or paths and unlabelled files, and enforces the per-label minimum.

    Args:
        corpus_dir: Root of a generated corpus.
        min_per_label: Minimum number of artifacts required for each label.

    Returns:
        A summary of the verified corpus.

    Raises:
        CorpusVerificationError: Listing every problem found.
    """
    root = corpus_dir.resolve()
    rows = read_labels(root)
    problems = _duplicate_problems(rows)
    for row in rows:
        problems.extend(_artifact_problems(root, row))
    labelled = {row.path for row in rows}
    problems.extend(
        f"unlabelled file: {path}" for path in _corpus_files(root) if path not in labelled
    )
    summary = CorpusSummary.from_rows(rows)
    problems.extend(
        f"only {count} {label} artifacts; at least {min_per_label} required"
        for label, count in summary.by_label.items()
        if count < min_per_label
    )
    if problems:
        raise CorpusVerificationError("\n".join(problems))
    return summary


def _duplicate_problems(rows: list[LabelRow]) -> list[str]:
    ids = Counter(row.sample_id for row in rows)
    paths = Counter(row.path for row in rows)
    return [f"duplicate sample_id: {key}" for key, n in ids.items() if n > 1] + [
        f"duplicate path: {key}" for key, n in paths.items() if n > 1
    ]


def _artifact_problems(root: Path, row: LabelRow) -> list[str]:
    try:
        path = _safe_join(root, row.path)
    except CorpusError as exc:
        return [str(exc)]
    if path.is_symlink() or not path.is_file():
        return [f"{row.sample_id}: {row.path} is missing or not a regular file"]
    size = path.stat().st_size
    if size > MAX_ARTIFACT_BYTES:
        return [f"{row.sample_id}: {row.path} exceeds {MAX_ARTIFACT_BYTES} bytes"]
    if size != row.size_bytes:
        return [f"{row.sample_id}: size {size} != labelled {row.size_bytes}"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != row.sha256:
        return [f"{row.sample_id}: sha256 mismatch for {row.path}"]
    return []


def _corpus_files(root: Path) -> list[str]:
    """Every non-directory entry under ``root`` except ``labels.csv``, as POSIX paths."""
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if (path.is_symlink() or not path.is_dir()) and path != root / LABELS_FILE
    )


def _safe_join(root: Path, relative: str) -> Path:
    """Join a labelled POSIX path onto ``root``, refusing anything that escapes it."""
    posix = PurePosixPath(relative)
    if posix.is_absolute() or ".." in posix.parts or not posix.parts or "\\" in relative:
        msg = f"unsafe corpus path: {relative!r}"
        raise CorpusError(msg)
    target = root.joinpath(*posix.parts)
    if not target.resolve().is_relative_to(root):
        msg = f"corpus path escapes the corpus root: {relative!r}"
        raise CorpusError(msg)
    return target


def catalogue_markdown(samples: Iterable[Sample]) -> str:
    """Render the corpus reference page (``docs/reference/corpus.md``).

    Args:
        samples: Samples in catalogue order.

    Returns:
        Markdown text ending with a newline.
    """
    sample_list = list(samples)
    counts = Counter(sample.label for sample in sample_list)
    summary = f"{counts[Label.MALICIOUS]} malicious and {counts[Label.BENIGN]} benign artifacts."
    lines = [
        "# Corpus catalogue",
        "",
        "<!-- Generated by `modelsentry corpus catalogue`; do not edit by hand. -->",
        "",
        f"{summary} See [Evaluation](../evaluation.md) for how labels are defined and used.",
        "",
        "| ID | Label | Format | Technique | Expected severity | Description |",
        "|---|---|---|---|---|---|",
    ]
    lines.extend(_catalogue_row(sample) for sample in sample_list)
    return "\n".join(lines) + "\n"


def _catalogue_row(sample: Sample) -> str:
    cells = (
        f"`{sample.sample_id}`",
        sample.label,
        sample.artifact_format,
        f"`{sample.technique}`",
        sample.expected_severity,
        sample.description,
    )
    return "| " + " | ".join(cells) + " |"
