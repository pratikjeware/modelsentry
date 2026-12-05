"""Tests for the safetensors writer and malformed variants."""

from collections.abc import Callable

import pytest
import safetensors as st_lib
from safetensors import SafetensorError
from safetensors.numpy import load

from modelsentry.corpus import safetensors
from modelsentry.corpus.safetensors import Malformation, SafeTensor
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample
from tests.conftest import samples_of

# safetensors 0.8.0 ships no annotation for ``deserialize``; declare the signature
# this test relies on (bytes in, list of (name, tensor-info) pairs out).
deserialize: Callable[[bytes], list[tuple[str, dict[str, object]]]] = st_lib.deserialize


def test_valid_file_loads_with_reference_library() -> None:
    tensors = (SafeTensor("w", "F32", (2, 3)), SafeTensor("b", "I64", (3,)))
    loaded = load(safetensors.safetensors_file(tensors, {"format": "np"}))
    assert loaded["w"].shape == (2, 3)
    assert str(loaded["b"].dtype) == "int64"


def test_header_is_padded_to_eight_bytes() -> None:
    data = safetensors.safetensors_file((SafeTensor("x", "U8", (3,)),), None)
    header_length = int.from_bytes(data[:8], "little")
    assert header_length % 8 == 0


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.SAFETENSORS, Label.BENIGN), ids=lambda s: s.sample_id
)
def test_benign_samples_deserialize(sample: Sample) -> None:
    # deserialize validates header and buffer without needing a framework dtype
    # (numpy has no bfloat16).
    assert deserialize(sample.build())


@pytest.mark.parametrize("kind", list(Malformation))
def test_malformed_variants_are_rejected_by_reference_library(kind: Malformation) -> None:
    with pytest.raises(SafetensorError):
        deserialize(safetensors.malformed_safetensors(kind))


def test_every_malformation_has_a_malicious_sample() -> None:
    techniques = {s.technique for s in samples_of(ArtifactFormat.SAFETENSORS, Label.MALICIOUS)}
    assert techniques == {f"malformed-header/{kind}" for kind in Malformation}
