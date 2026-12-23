"""Data model for corpus samples and their labels."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum


class Label(StrEnum):
    """Ground-truth class of a sample."""

    MALICIOUS = "malicious"
    BENIGN = "benign"


class ArtifactFormat(StrEnum):
    """On-disk format of a sample, matching the analyzers planned in README section 2."""

    PICKLE = "pickle"
    TORCH_ZIP = "torch-zip"
    JOBLIB = "joblib"
    NUMPY = "numpy"
    KERAS = "keras"
    KERAS_H5 = "keras-h5"
    GGUF = "gguf"
    SAFETENSORS = "safetensors"
    ONNX = "onnx"


class Severity(StrEnum):
    """Minimum severity a correct scanner must report for a sample.

    ``none`` means the sample must not produce any high or critical finding
    (the benign-corpus gate in AGENTS.md section A.6).
    """

    NONE = "none"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_EXTENSIONS = {
    ArtifactFormat.PICKLE: ".pkl",
    ArtifactFormat.TORCH_ZIP: ".pt",
    ArtifactFormat.JOBLIB: ".joblib",
    ArtifactFormat.NUMPY: ".npy",
    ArtifactFormat.KERAS: ".keras",
    ArtifactFormat.KERAS_H5: ".h5",
    ArtifactFormat.GGUF: ".gguf",
    ArtifactFormat.SAFETENSORS: ".safetensors",
    ArtifactFormat.ONNX: ".onnx",
}


@dataclass(frozen=True, slots=True)
class Sample:
    """One corpus artifact: its label metadata plus a function that builds its bytes.

    Attributes:
        sample_id: Stable identifier, e.g. ``"MAL-PKL-001"``.
        slug: Short kebab-case name used in the file name.
        artifact_format: On-disk format.
        technique: The attack (or benign pattern) the sample exercises.
        expected_severity: Minimum severity a correct scanner must report.
        description: One-sentence human-readable description.
        build: Zero-argument function returning the artifact bytes.
    """

    sample_id: str
    slug: str
    artifact_format: ArtifactFormat
    technique: str
    expected_severity: Severity
    description: str
    build: Callable[[], bytes]

    @property
    def label(self) -> Label:
        """Ground-truth class: a sample is benign exactly when nothing must be reported."""
        return Label.BENIGN if self.expected_severity is Severity.NONE else Label.MALICIOUS

    @property
    def relative_path(self) -> str:
        """POSIX path of the artifact relative to the corpus root."""
        extension = _EXTENSIONS[self.artifact_format]
        return f"{self.label}/{self.artifact_format}/{self.sample_id}_{self.slug}{extension}"
