"""Tests for PyTorch zip, joblib and NumPy container builders."""

import gzip
import io
import zipfile
import zlib

import numpy as np
import pytest

from modelsentry.corpus import containers
from modelsentry.corpus.containers import TensorSpec
from modelsentry.corpus.payloads import CANARY_FILE, CANARY_TEXT, PAYLOADS_BY_SLUG
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample
from tests.conftest import samples_of
from tests.unpickle_harness import record

TORCH_ALLOWED = {"collections.OrderedDict", "torch._utils._rebuild_tensor_v2"}


def _torch_parts(data: bytes) -> tuple[list[str], bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return archive.namelist(), archive.read("archive/data.pkl")


def test_tensor_spec_geometry() -> None:
    spec = TensorSpec("w", "FloatStorage", (2, 3, 4))
    assert spec.numel == 24
    assert spec.stride == (12, 4, 1)
    assert spec.nbytes == 96
    scalar = TensorSpec("s", "LongStorage", ())
    assert (scalar.numel, scalar.stride, scalar.nbytes) == (1, (), 8)


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.TORCH_ZIP, Label.BENIGN), ids=lambda s: s.sample_id
)
def test_benign_torch_zip_layout_and_globals(sample: Sample) -> None:
    names, data_pkl = _torch_parts(sample.build())
    assert names[0] == "archive/data.pkl"
    assert {"archive/byteorder", "archive/version", "archive/.format_version"} <= set(names)
    state, recording = record(data_pkl)
    assert set(recording.globals) <= TORCH_ALLOWED | {"torch." + g for g in _storages()}
    assert recording.calls  # _rebuild_tensor_v2 was recorded for each tensor.
    assert all(isinstance(pid, tuple) and pid[0] == "storage" for pid in recording.persistent_ids)
    assert isinstance(state, dict)
    assert len(recording.persistent_ids) == len(state)


def _storages() -> set[str]:
    return {"FloatStorage", "LongStorage", "HalfStorage", "ByteStorage"}


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.TORCH_ZIP, Label.MALICIOUS), ids=lambda s: s.sample_id
)
def test_malicious_torch_zip_hides_payload_among_tensors(sample: Sample) -> None:
    _, data_pkl = _torch_parts(sample.build())
    state, recording = record(data_pkl)
    assert isinstance(state, dict)
    assert "_metadata" in state
    assert "torch._utils._rebuild_tensor_v2" in recording.globals
    assert recording.called_with(CANARY_FILE) or recording.called_with(CANARY_TEXT)


def test_torch_storage_blobs_match_tensor_sizes() -> None:
    tensors = (TensorSpec("a", "HalfStorage", (3, 5)), TensorSpec("b", "ByteStorage", (7,)))
    data = containers.torch_zip(containers.torch_state_dict_pickle(tensors, None), tensors)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert len(archive.read("archive/data/0")) == 30
        assert len(archive.read("archive/data/1")) == 7


def test_deterministic_zip_has_fixed_timestamps() -> None:
    data = containers.deterministic_zip([("a.txt", b"a"), ("b.txt", b"b")])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert {info.date_time for info in archive.infolist()} == {(1980, 1, 1, 0, 0, 0)}
    assert data == containers.deterministic_zip([("a.txt", b"a"), ("b.txt", b"b")])


def test_joblib_compression_prefixes_and_round_trip() -> None:
    payload = b"\x80\x04pickle-bytes."
    zlib_data = containers.joblib_zlib(payload)
    gzip_data = containers.joblib_gzip(payload)
    assert zlib_data[:1] == b"\x78"  # joblib _ZLIB_PREFIX
    assert gzip_data[:2] == b"\x1f\x8b"  # joblib _GZIP_PREFIX
    assert zlib.decompress(zlib_data) == payload
    assert gzip.decompress(gzip_data) == payload
    assert gzip_data == containers.joblib_gzip(payload)  # mtime=0 keeps it reproducible


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.JOBLIB, Label.MALICIOUS), ids=lambda s: s.sample_id
)
def test_malicious_joblib_decompresses_to_canary_pickle(sample: Sample) -> None:
    raw = sample.build()
    data = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else zlib.decompress(raw)
    _, recording = record(data)
    assert recording.called_with(CANARY_FILE)


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.JOBLIB, Label.BENIGN), ids=lambda s: s.sample_id
)
def test_benign_joblib_has_no_calls(sample: Sample) -> None:
    raw = sample.build()
    data = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else zlib.decompress(raw)
    _, recording = record(data)
    assert recording.calls == []


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.NUMPY, Label.BENIGN), ids=lambda s: s.sample_id
)
def test_benign_npy_loads_without_pickle(sample: Sample) -> None:
    data = sample.build()
    array = np.load(io.BytesIO(data), allow_pickle=False)
    assert not array.any()


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.NUMPY, Label.MALICIOUS), ids=lambda s: s.sample_id
)
def test_malicious_npy_is_an_object_array_carrying_a_pickle(sample: Sample) -> None:
    data = sample.build()
    with pytest.raises(ValueError, match="allow_pickle=False"):
        np.load(io.BytesIO(data), allow_pickle=False)
    header_end = data.index(b"\n") + 1
    _, recording = record(data[header_end:])
    assert recording.called_with(CANARY_FILE) or recording.called_with(CANARY_TEXT)


def test_npy_header_is_64_byte_aligned() -> None:
    for shape in [(1,), (2, 3), (10, 20, 30)]:
        data = containers.npy("<f8", shape, b"")
        assert (data.index(b"\n") + 1) % 64 == 0


def test_injected_payload_is_optional() -> None:
    tensors = (TensorSpec("a", "FloatStorage", (1,)),)
    clean = containers.torch_state_dict_pickle(tensors, None)
    dirty = containers.torch_state_dict_pickle(tensors, PAYLOADS_BY_SLUG["os-system"])
    assert b"_metadata" not in clean
    assert b"_metadata" in dirty
