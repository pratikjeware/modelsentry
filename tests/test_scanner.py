"""Tests for file-level scanning: format dispatch and container handling."""

import bz2
import gzip
import io
import lzma
import pickle
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

from modelsentry.corpus import containers
from modelsentry.corpus.containers import TensorSpec
from modelsentry.corpus.keras import legacy_h5_external_link
from modelsentry.corpus.onnx import TRAVERSAL_VARIANTS, onnx_model
from modelsentry.corpus.payloads import PAYLOADS_BY_SLUG
from modelsentry.findings import ScanResult, Severity
from modelsentry.models import scanner as scanner_module
from modelsentry.models.limits import ScanLimits
from modelsentry.models.scanner import Scanner, iter_files
from modelsentry.models.streams import BoundedReader
from tests.scan_helpers import globals_of, rule_ids

OS_SYSTEM_P2 = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."
TENSORS = (TensorSpec("w", "FloatStorage", (2,)),)


def scan(tmp_path: Path, data: bytes, name: str = "model.bin", **limits: int) -> ScanResult:
    path = tmp_path / name
    path.write_bytes(data)
    # Without signatures: these tests are about the analyzers and containers.
    return Scanner(limits=ScanLimits(**limits), signatures=None).scan_file(path)


def _zip(entries: list[tuple[str, bytes]], compression: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


def _with_wrong_checksum(data: bytes) -> bytes:
    changed = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 14), (b"PK\x01\x02", 16)):
        changed[changed.index(signature) + offset] ^= 0xFF
    return bytes(changed)


def _tar(entries: list[tuple[str, bytes | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_malicious_torch_zip(tmp_path: Path) -> None:
    payload = PAYLOADS_BY_SLUG["posix-system"]
    data = containers.torch_zip(containers.torch_state_dict_pickle(TENSORS, payload), TENSORS)
    result = scan(tmp_path, data, "model.pt")
    assert result.artifact_format == "torch-zip"
    (finding,) = result.findings
    assert finding.evidence["global"] == "posix.system"
    assert finding.location.member == "archive/data.pkl"


def test_benign_torch_zip_and_npz(tmp_path: Path) -> None:
    data = containers.torch_zip(containers.torch_state_dict_pickle(TENSORS, None), TENSORS)
    assert scan(tmp_path, data, "model.pt").findings == ()
    npz = _zip([("a.npy", containers.npy("<f4", (2,), bytes(8)))])
    result = scan(tmp_path, npz, "arrays.npz")
    assert (result.artifact_format, result.findings) == ("npz", ())


def test_npz_with_object_array(tmp_path: Path) -> None:
    npz = _zip([("x.NPY", containers.npy("|O", (1,), OS_SYSTEM_P2))], zipfile.ZIP_DEFLATED)
    result = scan(tmp_path, npz, "arrays.npz")
    assert globals_of(list(result.findings)) == {"os.system"}


def test_zip_without_pickles_is_informational(tmp_path: Path) -> None:
    result = scan(tmp_path, _zip([("config.json", b"{}")]), "model.keras")
    assert result.artifact_format == "zip"
    assert rule_ids(list(result.findings)) == ["MS-FMT-001"]
    assert result.max_severity is Severity.INFO


def test_malformed_zip(tmp_path: Path) -> None:
    result = scan(tmp_path, b"PK\x03\x04 truncated", "model.pt")
    assert rule_ids(list(result.findings)) == ["MS-FMT-003"]


def test_corrupt_deflated_member(tmp_path: Path) -> None:
    data = bytearray(_zip([("archive/data.pkl", OS_SYSTEM_P2 * 50)], zipfile.ZIP_DEFLATED))
    start = data.index(b"data.pkl") + len(b"data.pkl")
    data[start] = 0xFF  # A deflate block of the reserved type.
    result = scan(tmp_path, bytes(data), "model.pt")
    assert "MS-FMT-003" in rule_ids(list(result.findings))


def test_unsupported_zip_compression_method(tmp_path: Path) -> None:
    data = bytearray(_zip([("archive/data.pkl", OS_SYSTEM_P2)]))
    for signature, offset in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        position = data.index(signature) + offset
        data[position : position + 2] = struct.pack("<H", 99)
    result = scan(tmp_path, bytes(data), "model.pt")
    assert rule_ids(list(result.findings)) == ["MS-FMT-003"]
    assert "malformed zip member" in result.findings[0].message
    assert result.max_severity is Severity.HIGH


@pytest.mark.parametrize("size", [1, 10_000])
def test_wrong_zip_checksum_does_not_hide_the_pickle(tmp_path: Path, size: int) -> None:
    data = _with_wrong_checksum(_zip([("archive/data.pkl", OS_SYSTEM_P2 * size)]))
    result = scan(tmp_path, data, "model.pt", max_streams=size)
    assert globals_of(list(result.findings)) == {"os.system"}
    assert result.max_severity is Severity.CRITICAL
    assert "wrong checksum" in result.findings[-1].message


def test_wrong_zip_checksum_alone_is_medium(tmp_path: Path) -> None:
    data = _with_wrong_checksum(_zip([("archive/data.pkl", pickle.dumps({}))]))
    (finding,) = scan(tmp_path, data, "model.pt").findings
    assert (finding.rule_id, finding.severity) == ("MS-FMT-003", Severity.MEDIUM)
    assert finding.location.member == "archive/data.pkl"


def test_zip_member_marked_as_encrypted_is_high(tmp_path: Path) -> None:
    data = bytearray(_zip([("archive/data.pkl", OS_SYSTEM_P2)]))
    data[data.index(b"PK\x01\x02") + 8] |= 1
    (finding,) = scan(tmp_path, bytes(data), "model.pt").findings
    assert (finding.rule_id, finding.severity) == ("MS-FMT-003", Severity.HIGH)


def test_zip_member_with_two_names_is_high(tmp_path: Path) -> None:
    data = _zip([("archive/data.pkl", OS_SYSTEM_P2)]).replace(b"archive/", b"brchive/", 1)
    (finding,) = scan(tmp_path, data, "model.pt").findings
    assert (finding.rule_id, finding.severity) == ("MS-FMT-003", Severity.HIGH)


def test_zip_member_limit(tmp_path: Path) -> None:
    data = _zip([("a/data.pkl", OS_SYSTEM_P2), ("b/data.pkl", OS_SYSTEM_P2)])
    result = scan(tmp_path, data, "model.pt", max_members=1)
    assert rule_ids(list(result.findings)) == ["MS-SCAN-001", "MS-PKL-001"]


def test_legacy_tar_checkpoint(tmp_path: Path) -> None:
    data = _tar(
        [
            ("sys_info", pickle.dumps({"protocol_version": 1001}, protocol=2)),
            ("pickle", OS_SYSTEM_P2),
            ("storages", b"raw tensor bytes"),
            ("tensors", None),
        ]
    )
    result = scan(tmp_path, data, "legacy.tar")
    assert result.artifact_format == "tar"
    (finding,) = result.findings
    assert finding.location.member == "pickle"


def test_tar_member_limit_and_malformed_tar(tmp_path: Path) -> None:
    data = _tar([("pickle", OS_SYSTEM_P2), ("other", OS_SYSTEM_P2)])
    limited = scan(tmp_path, data, "legacy.tar", max_members=1)
    assert rule_ids(list(limited.findings)) == ["MS-PKL-001", "MS-SCAN-001"]
    broken = bytearray(data)
    broken[148:156] = b"0000000\x00"  # wrong header checksum
    result = scan(tmp_path, bytes(broken), "broken.tar")
    assert rule_ids(list(result.findings)) == ["MS-FMT-003"]


def test_truncated_tar_member(tmp_path: Path) -> None:
    data = _tar([("pickle", OS_SYSTEM_P2 + bytes(2000))])
    result = scan(tmp_path, data[:700], "short.tar")
    assert "MS-FMT-003" in rule_ids(list(result.findings))


def test_legacy_concatenated_pickles(tmp_path: Path) -> None:
    header = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2) + pickle.dumps(1001, protocol=2)
    result = scan(tmp_path, header + OS_SYSTEM_P2 + b"\x00raw storages", "legacy.pt")
    assert globals_of(list(result.findings)) == {"os.system"}


@pytest.mark.parametrize(
    ("compress", "label"),
    [
        (gzip.compress, "gzip-compressed"),
        (lambda d: zlib.compress(d, 3), "zlib-compressed"),
        (bz2.compress, "bz2-compressed"),
        (lzma.compress, "xz-compressed"),
    ],
)
def test_compressed_pickles(tmp_path: Path, compress: object, label: str) -> None:
    assert callable(compress)
    result = scan(tmp_path, compress(OS_SYSTEM_P2), "model.joblib")
    assert result.artifact_format == label
    (finding,) = result.findings
    assert finding.location.member == f"{label.split('-', maxsplit=1)[0]}-decompressed"
    benign = scan(tmp_path, compress(pickle.dumps({"a": 1}, protocol=0)), "ok.joblib")
    assert benign.findings == ()


def test_lz4_is_reported_as_unsupported(tmp_path: Path) -> None:
    result = scan(tmp_path, b"\x04\x22\x4d\x18 payload", "model.joblib")
    assert result.artifact_format == "lz4-compressed"
    assert rule_ids(list(result.findings)) == ["MS-FMT-002"]


def test_corrupt_gzip(tmp_path: Path) -> None:
    result = scan(tmp_path, b"\x1f\x8b\x08\x00garbage-after-header", "model.joblib")
    assert rule_ids(list(result.findings)) == ["MS-FMT-003"]


def test_decompression_bomb_is_bounded(tmp_path: Path) -> None:
    data = gzip.compress(pickle.dumps(bytes(2_000_000), protocol=4))
    result = scan(tmp_path, data, "bomb.joblib", max_stream_bytes=1_000_000)
    assert rule_ids(list(result.findings)) == ["MS-SCAN-001"]
    assert "decompressed gzip size limit" in result.findings[0].message


def test_compressed_non_pickle_content(tmp_path: Path) -> None:
    gguf = scan(tmp_path, gzip.compress(b"GGUF\x03\x00\x00\x00"), "m.gz")
    assert "format gguf inside gzip" in gguf.findings[0].message
    text = scan(tmp_path, gzip.compress(b"hello world"), "t.gz")
    assert "unrecognised format inside gzip" in text.findings[0].message


def test_protocol_0_pickle_that_looks_like_zlib(tmp_path: Path) -> None:
    data = b"(S'touch x'\nios\nsystem\n."
    result = scan(tmp_path, data, "model.pkl")
    assert result.artifact_format == "pickle"
    assert globals_of(list(result.findings)) == {"os.system"}


def test_garbage_with_zlib_signature(tmp_path: Path) -> None:
    result = scan(tmp_path, b"\x78\x9cgarbage", "x.bin")
    assert (result.artifact_format, rule_ids(list(result.findings))) == ("zlib", ["MS-FMT-003"])


def _npy_raw(major: int, header: str, body: bytes = b"") -> bytes:
    encoded = header.encode("utf-8" if major == 3 else "latin1")
    length = struct.pack("<H" if major == 1 else "<I", len(encoded))
    return b"\x93NUMPY" + bytes([major, 0]) + length + encoded + body


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (containers.npy("|O", (1,), OS_SYSTEM_P2), ["MS-PKL-001"]),
        (containers.npy("<f8", (2,), bytes(16)), []),
        (_npy_raw(2, "{'descr': [('a', '|O')], 'shape': (1,)}", OS_SYSTEM_P2), ["MS-PKL-001"]),
        (_npy_raw(3, "{'descr': '<U1', 'shape': (1,), 'name': 'é'}"), []),
        (_npy_raw(1, "{'descr': 5, 'shape': (1,)}"), []),
        (_npy_raw(9, "{}"), ["MS-FMT-003"]),
        (_npy_raw(1, "{'shape': (1,)}"), ["MS-FMT-003"]),
        (_npy_raw(1, "[1, 2]"), ["MS-FMT-003"]),
        (_npy_raw(1, "{'descr': '|O',"), ["MS-FMT-003"]),
        (_npy_raw(1, "{'descr': __import__('os')}"), ["MS-FMT-003"]),
        (b"\x93NUMPY\x02\x00\x00\x00\x00\x01", ["MS-FMT-003"]),
        (b"\x93NUMPY\x01", ["MS-FMT-003"]),
        (b"\x93NUMPY\x01\x00\x10", ["MS-FMT-003"]),
    ],
)
def test_numpy_files(tmp_path: Path, data: bytes, expected: list[str]) -> None:
    result = scan(tmp_path, data, "a.npy")
    assert result.artifact_format == "numpy"
    assert rule_ids(list(result.findings)) == expected


def test_npz_member_without_magic(tmp_path: Path) -> None:
    result = scan(tmp_path, _zip([("a.npy", b"not numpy")]), "a.npz")
    assert "missing NUMPY magic" in result.findings[0].message


@pytest.mark.parametrize(
    ("data", "label", "rule"),
    [
        (b"\x89HDF\r\n\x1a\n" + bytes(8), "hdf5", "MS-FMT-003"),
        (b"GGUF\x03\x00\x00\x00", "gguf", "MS-FMT-003"),
        (struct.pack("<Q", 20) + b'{"a": 1}', "safetensors", "MS-ST-001"),
    ],
)
def test_truncated_files_of_other_formats(
    tmp_path: Path, data: bytes, label: str, rule: str
) -> None:
    result = scan(tmp_path, data)
    assert (result.artifact_format, rule_ids(list(result.findings))) == (label, [rule])


KERAS_GADGET = b'{"class_name": "function", "module": "os", "config": "system"}'


def test_keras_zip_members(tmp_path: Path) -> None:
    keras = scan(tmp_path, _zip([("config.json", KERAS_GADGET)]), "m.keras")
    assert (keras.artifact_format, rule_ids(list(keras.findings))) == ("keras", ["MS-KER-002"])
    assert keras.findings[0].location.member == "config.json"
    nested = scan(tmp_path, _zip([("sub/config.json", KERAS_GADGET)]), "m.zip")
    assert rule_ids(list(nested.findings)) == ["MS-FMT-001"]


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_hdf5_zip_member(tmp_path: Path, compression: int) -> None:
    result = scan(
        tmp_path, _zip([("model.weights.h5", legacy_h5_external_link())], compression), "m.keras"
    )
    assert (result.artifact_format, rule_ids(list(result.findings))) == ("keras", ["MS-KER-004"])


def test_oversized_keras_members(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner_module, "MAX_CONFIG_BYTES", 10)
    monkeypatch.setattr(scanner_module, "_MAX_COMPRESSED_HDF5", 10)
    config = scan(tmp_path, _zip([("config.json", KERAS_GADGET)]), "m.keras")
    assert rule_ids(list(config.findings)) == ["MS-SCAN-001"]
    archive = _zip([("w.h5", legacy_h5_external_link())], zipfile.ZIP_DEFLATED)
    weights = scan(tmp_path, archive, "m.keras")
    assert rule_ids(list(weights.findings)) == ["MS-SCAN-001"]


def test_formats_hidden_behind_leading_data(tmp_path: Path) -> None:
    prefixed_zip = scan(tmp_path, b"harmless text\n" + _zip([("config.json", KERAS_GADGET)]))
    assert prefixed_zip.artifact_format == "keras"
    assert "MS-KER-002" in rule_ids(list(prefixed_zip.findings))
    for size in (512, 2048):
        hdf5 = scan(tmp_path, b"#" * size + legacy_h5_external_link())
        assert hdf5.artifact_format == "hdf5"
        assert "MS-KER-004" in rule_ids(list(hdf5.findings))


def test_file_that_is_both_onnx_and_zip_gets_both_analyses(tmp_path: Path) -> None:
    model = onnx_model(TRAVERSAL_VARIANTS["parent-directory"][0])
    archive = _zip([("config.json", KERAS_GADGET)])
    # The zip becomes the payload of an unknown length-delimited protobuf field.
    length = bytes([len(archive) % 128 | 128, len(archive) // 128])
    result = scan(tmp_path, model + b"\xfa\x7f" + length + archive)
    assert result.artifact_format == "onnx"
    assert {"MS-ONNX-001", "MS-KER-002"} <= set(rule_ids(list(result.findings)))


def test_signatures_see_the_part_after_the_pickle(tmp_path: Path) -> None:
    shell = b"bash -c 'cat </dev/tcp/127.0.0.1/9'"
    path = tmp_path / "m.bin"
    for data in (
        pickle.dumps(1, protocol=2) + shell,
        gzip.compress(pickle.dumps(1, protocol=2) + shell),
        _zip([("archive/data.pkl", pickle.dumps(1, protocol=2) + shell)]),
        _tar([("pickle", pickle.dumps(1, protocol=2) + shell)]),
        b"some text " + shell,
    ):
        path.write_bytes(data)
        assert "MS-YAR-001" in rule_ids(list(Scanner().scan_file(path).findings))


def test_unknown_files(tmp_path: Path) -> None:
    text = scan(tmp_path, b"# README\nnothing to see", "README.md")
    assert (text.artifact_format, rule_ids(list(text.findings))) == ("unknown", ["MS-FMT-001"])
    proto0 = scan(tmp_path, pickle.dumps([1, 2], protocol=0), "model.dat")
    assert (proto0.artifact_format, proto0.findings) == ("pickle", ())


def test_unreadable_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = Scanner().scan_file(tmp_path)
    assert rule_ids(list(directory.findings)) == ["MS-SCAN-002"]
    assert "not a regular file" in directory.findings[0].message
    locked = tmp_path / "locked.pkl"
    locked.write_bytes(OS_SYSTEM_P2)

    def deny(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied")

    scanner = Scanner()
    monkeypatch.setattr(Path, "open", deny)
    result = scanner.scan_file(locked)
    assert rule_ids(list(result.findings)) == ["MS-SCAN-002"]
    assert result.findings[0].message == "file could not be read: Permission denied"


def test_iter_files_and_scan_paths(tmp_path: Path) -> None:
    (tmp_path / "b").mkdir()
    (tmp_path / "a.pkl").write_bytes(OS_SYSTEM_P2)
    (tmp_path / "b" / "c.pkl").write_bytes(pickle.dumps(1, protocol=2))
    (tmp_path / "link.pkl").symlink_to(tmp_path / "a.pkl")
    explicit = tmp_path / "b" / "c.pkl"
    files = list(iter_files([tmp_path, explicit]))
    assert files == [tmp_path / "a.pkl", tmp_path / "b" / "c.pkl", explicit]
    results = Scanner().scan_paths([tmp_path])
    assert [r.max_severity for r in results] == [Severity.CRITICAL, None]


def test_signatures_still_see_a_stream_that_exceeds_its_limit() -> None:
    reader = BoundedReader(io.BytesIO(b"abcdefgh"), 4, "test size", record=8)
    assert reader.read(2) == b"ab"
    assert reader.recorded() == b"ab"  # The next read crosses the limit; no exception.
