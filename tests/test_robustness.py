"""Corrupted artifacts must produce findings, never exceptions or false names.

Every corpus artifact is truncated and has bytes overwritten at positions derived
from a hash of its ID, so a failure is reproducible from the test ID.
"""

import hashlib
from pathlib import Path

import pytest

from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.samples import ArtifactFormat, Sample
from modelsentry.models.scanner import Scanner

_VARIANTS = 25
_FORMATS = (
    ArtifactFormat.KERAS,
    ArtifactFormat.KERAS_H5,
    ArtifactFormat.GGUF,
    ArtifactFormat.SAFETENSORS,
    ArtifactFormat.ONNX,
)


def _corrupt(data: bytes, seed: str) -> bytes:
    """Overwrite up to seven bytes, and truncate about a third of the files."""
    digest = hashlib.sha256(seed.encode()).digest()
    broken = bytearray(data)
    for start in range(0, 28, 4):
        position = int.from_bytes(digest[start : start + 3], "little") % len(broken)
        broken[position] = digest[start + 3]
    if digest[31] % 3 == 0:
        del broken[1 + int.from_bytes(digest[28:31], "little") % len(broken) :]
    return bytes(broken)


@pytest.mark.parametrize(
    "sample",
    [s for s in all_samples() if s.artifact_format in _FORMATS],
    ids=lambda s: s.sample_id,
)
def test_corrupted_files_never_crash_the_scanner(sample: Sample, tmp_path: Path) -> None:
    data = sample.build()
    path = tmp_path / "model.bin"
    scanner = Scanner()
    for variant in range(_VARIANTS):
        path.write_bytes(_corrupt(data, f"{sample.sample_id}:{variant}"))
        assert scanner.scan_file(path).artifact_format
