"""Measure detection against the labelled corpus (README section 8, evaluation.md).

The corpus is verified first (hashes, sizes, paths), so a tampered corpus can never
produce a passing score. Each artifact is then scanned and compared with its
``expected_severity`` label:

* a malicious sample is **detected** when some finding is at least as severe as its
  expected severity;
* a benign sample is a **false positive** when it has any high or critical finding.

The gate passes when every in-scope malicious sample is detected and no benign sample
(of any format) is a false positive. Since M2 every corpus format is in scope.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from modelsentry.corpus.build import read_labels, verify_corpus
from modelsentry.corpus.samples import ArtifactFormat, Label
from modelsentry.findings import ScanResult, Severity
from modelsentry.models.scanner import Scanner

ALL_FORMATS = frozenset(ArtifactFormat)
"""Every corpus format; the default evaluation scope."""

PICKLE_FORMATS = frozenset(
    {ArtifactFormat.PICKLE, ArtifactFormat.TORCH_ZIP, ArtifactFormat.JOBLIB, ArtifactFormat.NUMPY}
)
"""Formats that carry pickles, the ones the external scanners support (crosscheck)."""


@dataclass(frozen=True, slots=True)
class SampleOutcome:
    """One labelled artifact and what the scanner made of it.

    Attributes:
        sample_id: Corpus sample ID.
        label: Ground truth.
        artifact_format: Corpus format label.
        expected: Minimum severity a correct scanner must report.
        result: The scan result.
    """

    sample_id: str
    label: Label
    artifact_format: ArtifactFormat
    expected: Severity | None
    result: ScanResult

    @property
    def detected(self) -> bool:
        """A malicious sample produced a finding at or above its expected severity."""
        worst = self.result.max_severity
        return self.expected is not None and worst is not None and worst >= self.expected

    @property
    def false_positive(self) -> bool:
        """A benign sample produced a high or critical finding."""
        worst = self.result.max_severity
        return self.label is Label.BENIGN and worst is not None and worst >= Severity.HIGH


@dataclass(frozen=True, slots=True)
class Evaluation:
    """Outcomes for a whole corpus.

    Attributes:
        outcomes: One entry per labelled artifact, in ``labels.csv`` order.
        scope: Formats whose malicious samples count towards recall.
    """

    outcomes: tuple[SampleOutcome, ...]
    scope: frozenset[ArtifactFormat]

    @property
    def in_scope_malicious(self) -> tuple[SampleOutcome, ...]:
        """Malicious samples of in-scope formats."""
        return tuple(
            o
            for o in self.outcomes
            if o.label is Label.MALICIOUS and o.artifact_format in self.scope
        )

    @property
    def missed(self) -> tuple[SampleOutcome, ...]:
        """In-scope malicious samples that were not detected."""
        return tuple(o for o in self.in_scope_malicious if not o.detected)

    @property
    def false_positives(self) -> tuple[SampleOutcome, ...]:
        """Benign samples with a high or critical finding."""
        return tuple(o for o in self.outcomes if o.false_positive)

    @property
    def benign(self) -> tuple[SampleOutcome, ...]:
        """All benign samples."""
        return tuple(o for o in self.outcomes if o.label is Label.BENIGN)

    @property
    def recall(self) -> float:
        """Detected / in-scope malicious (1.0 when there are none)."""
        total = len(self.in_scope_malicious)
        return 1.0 if total == 0 else (total - len(self.missed)) / total

    @property
    def false_positive_rate(self) -> float:
        """Benign samples with high/critical findings / benign samples."""
        total = len(self.benign)
        return 0.0 if total == 0 else len(self.false_positives) / total

    @property
    def passed(self) -> bool:
        """100% in-scope recall and no high/critical finding on any benign sample."""
        return not self.missed and not self.false_positives


def evaluate_corpus(
    corpus_dir: Path, scanner: Scanner, scope: Iterable[ArtifactFormat] = ALL_FORMATS
) -> Evaluation:
    """Verify, scan and score a generated corpus.

    Args:
        corpus_dir: Corpus root containing ``labels.csv``.
        scanner: Configured scanner.
        scope: Formats whose malicious samples count towards recall.

    Raises:
        CorpusVerificationError: If the corpus does not match its labels.
    """
    root = corpus_dir.resolve()
    verify_corpus(root, min_per_label=0)
    outcomes = []
    for row in read_labels(root):
        path = root.joinpath(*PurePosixPath(row.path).parts)
        expected = None if row.label is Label.BENIGN else Severity(row.expected_severity.value)
        outcomes.append(
            SampleOutcome(row.sample_id, row.label, row.format, expected, scanner.scan_file(path))
        )
    return Evaluation(tuple(outcomes), frozenset(scope))
