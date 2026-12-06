"""Scan model files: detect the format, unwrap containers, analyse every pickle.

Supported pickle carriers (layouts checked against the writers' source, see
``modelsentry/corpus/containers.py`` for versions):

* raw pickles of any protocol, including several pickles concatenated in one file
  (legacy non-zip ``torch.save`` output);
* zip archives: every ``*.pkl``/``*.pickle`` member is a pickle (PyTorch
  ``<archive>/data.pkl``, TorchScript ``constants.pkl``) and every ``*.npy`` member is
  a NumPy array (``.npz``). Other members (raw tensor storages) are never unpickled
  by their loaders and are not analysed;
* tar archives (legacy PyTorch ``sys_info``/``pickle``/``storages``/``tensors``):
  every member that starts with a pickle header;
* joblib compression: zlib, gzip, bz2 and xz/LZMA (stdlib, streamed); LZ4 is reported
  as unsupported;
* NumPy ``.npy``: the pickle after the header of object (``O``) dtype arrays.

Files of unknown format are tried as protocol 0/1 pickles, which have no magic
number. Nothing is ever loaded, unpickled or extracted to disk.
"""

import ast
import bz2
import gzip
import lzma
import os
import struct
import tarfile
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, BinaryIO, cast

from modelsentry.findings import Finding, ScanResult
from modelsentry.models.errors import StreamReadError
from modelsentry.models.limits import ScanLimits
from modelsentry.models.pickle_scan import StreamContext, scan_pickles
from modelsentry.models.policy import PicklePolicy, default_policy
from modelsentry.models.sniff import SNIFF_BYTES, Kind, sniff
from modelsentry.models.streams import BinarySource, BoundedReader, ZlibReader
from modelsentry.rules import (
    FMT_MALFORMED_CONTAINER,
    FMT_NOT_ANALYSED,
    FMT_UNSUPPORTED_COMPRESSION,
    SCAN_LIMIT,
    SCAN_UNREADABLE,
)

_PICKLE_SUFFIXES = (".pkl", ".pickle")
_NPY_SUFFIX = ".npy"
_NPY_MAGIC = b"\x93NUMPY"
_NPY_PREFIX = 8  # magic (6 bytes) + major + minor version
_NPY_HEADER_LENGTH = {1: "<H", 2: "<I", 3: "<I"}
_NPY_MAX_HEADER = 1024 * 1024
_NPY_OBJECT_KIND = "O"
_NPY_UTF8_VERSION = 3  # Format 3.0 headers are UTF-8; 1.0 and 2.0 are latin-1.
_COMPRESSIONS = frozenset({Kind.GZIP, Kind.ZLIB, Kind.BZ2, Kind.XZ})
_ZIP_OPEN_ERRORS = (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, OSError)


@dataclass(frozen=True, slots=True)
class Scanner:
    r"""Scan files with one policy and one set of limits.

    Attributes:
        policy: Pickle import policy.
        limits: Resource limits.

    Example:
        >>> import tempfile, pathlib
        >>> with tempfile.TemporaryDirectory() as tmp:
        ...     path = pathlib.Path(tmp, "m.pkl")
        ...     _ = path.write_bytes(b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R.")
        ...     result = Scanner().scan_file(path)
        >>> result.artifact_format, result.findings[0].rule_id
        ('pickle', 'MS-PKL-001')
    """

    policy: PicklePolicy = field(default_factory=default_policy)
    limits: ScanLimits = field(default_factory=ScanLimits)

    def scan_file(self, path: Path) -> ScanResult:
        """Scan one file; problems with the file are findings, never exceptions."""
        ctx = StreamContext(str(path), None, self.policy, self.limits)
        if not path.is_file():
            return _unreadable(ctx, "not a regular file")
        try:
            with path.open("rb") as handle:
                kind = sniff(handle.read(SNIFF_BYTES))
                handle.seek(0)
                label, findings = self._scan_handle(handle, kind, ctx)
        except OSError as exc:
            return _unreadable(ctx, f"could not be read: {exc.strerror or exc}")
        return ScanResult(str(path), label, tuple(findings))

    def scan_paths(self, paths: Iterable[Path]) -> list[ScanResult]:
        """Scan files and, recursively, the files inside directories (sorted)."""
        return [self.scan_file(path) for path in iter_files(paths)]

    def _scan_handle(
        self, handle: BinaryIO, kind: Kind, ctx: StreamContext
    ) -> tuple[str, list[Finding]]:
        if kind is Kind.ZIP:
            return _scan_zip(handle, ctx)
        if kind is Kind.TAR:
            return "tar", _scan_tar(handle, ctx)
        reader = BoundedReader(handle, self.limits.max_stream_bytes, "file size")
        if kind not in _COMPRESSIONS:
            return _STREAM_SCANNERS.get(kind, _probe)(reader, ctx, kind)
        findings = _scan_compressed(kind, reader, ctx)
        if findings is not None:
            return f"{kind}-compressed", findings
        handle.seek(0)  # Not really zlib (a weak 2-byte signature): try as a pickle.
        return _probe(BoundedReader(handle, self.limits.max_stream_bytes, "file size"), ctx, kind)


def iter_files(paths: Iterable[Path]) -> Iterator[Path]:
    """Yield each path; for directories, every regular file below them in sorted order.

    Symbolic links inside directories are skipped so a scan cannot wander outside
    the tree; paths given explicitly are used as they are.
    """
    for path in paths:
        if not path.is_dir():
            yield path
            continue
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs.sort()
            for name in sorted(files):
                candidate = Path(root, name)
                if not candidate.is_symlink():
                    yield candidate


def _unreadable(ctx: StreamContext, reason: str) -> ScanResult:
    finding = ctx.finding(SCAN_UNREADABLE, f"file {reason}")
    return ScanResult(ctx.path, Kind.UNKNOWN.value, (finding,))


def _not_analysed(ctx: StreamContext, what: str) -> Finding:
    return ctx.finding(FMT_NOT_ANALYSED, f"{what}: no analyzer in this version")


def _scan_raw_pickle(
    reader: BoundedReader, ctx: StreamContext, _kind: Kind
) -> tuple[str, list[Finding]]:
    return "pickle", scan_pickles(reader, ctx) or []


def _scan_npy_file(
    reader: BoundedReader, ctx: StreamContext, _kind: Kind
) -> tuple[str, list[Finding]]:
    return "numpy", _scan_npy(reader, ctx)


def _lz4(_reader: BoundedReader, ctx: StreamContext, _kind: Kind) -> tuple[str, list[Finding]]:
    message = "lz4-compressed content was not analysed (no LZ4 support)"
    return "lz4-compressed", [ctx.finding(FMT_UNSUPPORTED_COMPRESSION, message)]


def _later_milestone(
    _reader: BoundedReader, ctx: StreamContext, kind: Kind
) -> tuple[str, list[Finding]]:
    return str(kind), [_not_analysed(ctx, f"format {kind}")]


def _probe(reader: BoundedReader, ctx: StreamContext, kind: Kind) -> tuple[str, list[Finding]]:
    """Try data of unknown format as a protocol 0/1 pickle."""
    findings = scan_pickles(reader, ctx, probe=True)
    if findings is not None:
        return "pickle", findings
    if kind is Kind.ZLIB:
        return "zlib", [ctx.finding(FMT_MALFORMED_CONTAINER, "malformed zlib stream")]
    return "unknown", [_not_analysed(ctx, "unrecognised format")]


_STREAM_SCANNERS: dict[
    Kind, Callable[[BoundedReader, StreamContext, Kind], tuple[str, list[Finding]]]
] = {
    Kind.PICKLE: _scan_raw_pickle,
    Kind.NUMPY: _scan_npy_file,
    Kind.LZ4: _lz4,
    Kind.HDF5: _later_milestone,
    Kind.GGUF: _later_milestone,
    Kind.SAFETENSORS: _later_milestone,
}


def _decompressor(kind: Kind, reader: BoundedReader) -> BinarySource:
    # The stdlib decompressors only call read() while reading forward (seek is used
    # for rewinding, which never happens here), so the non-seekable reader suffices.
    source = cast(IO[bytes], reader)
    if kind is Kind.GZIP:
        return gzip.GzipFile(fileobj=source, mode="rb")
    if kind is Kind.BZ2:
        return bz2.BZ2File(source)
    if kind is Kind.XZ:
        return lzma.LZMAFile(source)
    return ZlibReader(reader)


def _scan_compressed(kind: Kind, reader: BoundedReader, ctx: StreamContext) -> list[Finding] | None:
    """Analyse the decompressed content; ``None`` if a zlib guess was wrong."""
    nested = ctx.nested(f"{kind}-decompressed")
    inner = BoundedReader(
        _decompressor(kind, reader), ctx.limits.max_stream_bytes, f"decompressed {kind} size"
    )
    try:
        head = inner.peek(SNIFF_BYTES)
    except StreamReadError as exc:
        if kind is Kind.ZLIB:
            return None
        return [ctx.finding(FMT_MALFORMED_CONTAINER, str(exc))]
    inner_kind = sniff(head)
    if inner_kind not in {Kind.PICKLE, Kind.UNKNOWN}:
        return [_not_analysed(nested, f"format {inner_kind} inside {kind}")]
    findings = scan_pickles(inner, nested, probe=inner_kind is Kind.UNKNOWN)
    if findings is None:
        return [_not_analysed(nested, f"unrecognised format inside {kind}")]
    return findings


def _member_kind(name: str) -> Kind | None:
    lowered = name.lower()
    if lowered.endswith(_PICKLE_SUFFIXES):
        return Kind.PICKLE
    if lowered.endswith(_NPY_SUFFIX):
        return Kind.NUMPY
    return None


def _scan_zip(handle: BinaryIO, ctx: StreamContext) -> tuple[str, list[Finding]]:
    try:
        archive = zipfile.ZipFile(handle)
    except _ZIP_OPEN_ERRORS as exc:
        return "zip", [ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed zip: {exc}")]
    findings: list[Finding] = []
    kinds: set[Kind] = set()
    with archive:
        members = archive.infolist()
        if len(members) > ctx.limits.max_members:
            message = f"limit of {ctx.limits.max_members} archive members reached"
            findings.append(ctx.finding(SCAN_LIMIT, message))
        for info in members[: ctx.limits.max_members]:
            kind = _member_kind(info.filename)
            if kind is not None:
                kinds.add(kind)
                findings.extend(_scan_zip_member(archive, info, kind, ctx.nested(info.filename)))
    if not kinds:
        findings.append(_not_analysed(ctx, "zip archive without .pkl or .npy members"))
    label = "torch-zip" if Kind.PICKLE in kinds else "npz" if kinds else "zip"
    return label, findings


def _scan_zip_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, kind: Kind, ctx: StreamContext
) -> list[Finding]:
    try:
        with archive.open(info) as member:
            reader = BoundedReader(member, ctx.limits.max_stream_bytes, "zip member size")
            if kind is Kind.PICKLE:
                return scan_pickles(reader, ctx) or []
            return _scan_npy(reader, ctx)
    except _ZIP_OPEN_ERRORS as exc:
        return [ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed zip member: {exc}")]


def _scan_tar(handle: BinaryIO, ctx: StreamContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with tarfile.open(fileobj=handle, mode="r:") as archive:
            for count, member in enumerate(archive):
                if count >= ctx.limits.max_members:
                    message = f"limit of {ctx.limits.max_members} archive members reached"
                    findings.append(ctx.finding(SCAN_LIMIT, message))
                    break
                findings.extend(_scan_tar_member(archive, member, ctx.nested(member.name)))
    except (tarfile.TarError, StreamReadError) as exc:
        findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed tar: {exc}"))
    return findings


def _scan_tar_member(
    archive: tarfile.TarFile, member: tarfile.TarInfo, ctx: StreamContext
) -> list[Finding]:
    extracted = archive.extractfile(member) if member.isfile() else None
    if extracted is None:
        return []
    reader = BoundedReader(extracted, ctx.limits.max_stream_bytes, "tar member size")
    if sniff(reader.peek(SNIFF_BYTES)) is not Kind.PICKLE:
        return []
    return scan_pickles(reader, ctx) or []


def _scan_npy(reader: BoundedReader, ctx: StreamContext) -> list[Finding]:
    """Analyse the pickle inside an object-dtype ``.npy`` (numpy/lib/format.py)."""
    try:
        header = _read_npy_header(reader)
    except (ValueError, SyntaxError, MemoryError, RecursionError, StreamReadError) as exc:
        return [ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed .npy header: {exc}")]
    if not _has_object_dtype(header.get("descr")):
        return []
    return scan_pickles(reader, ctx) or []


def _read_npy_header(reader: BoundedReader) -> dict[object, object]:
    prefix = reader.read(_NPY_PREFIX)
    if len(prefix) < _NPY_PREFIX or not prefix.startswith(_NPY_MAGIC):
        msg = "missing NUMPY magic"
        raise ValueError(msg)
    major = prefix[len(_NPY_MAGIC)]
    if major not in _NPY_HEADER_LENGTH:
        msg = f"unsupported format version {major}"
        raise ValueError(msg)
    length_format = _NPY_HEADER_LENGTH[major]
    raw_length = reader.read(struct.calcsize(length_format))
    if len(raw_length) != struct.calcsize(length_format):
        msg = "truncated header length"
        raise ValueError(msg)
    (length,) = struct.unpack(length_format, raw_length)
    if length > _NPY_MAX_HEADER:
        msg = f"header of {length} bytes exceeds {_NPY_MAX_HEADER}"
        raise ValueError(msg)
    text = reader.read(length).decode("utf-8" if major == _NPY_UTF8_VERSION else "latin1")
    # NumPy parses the header the same way (numpy.lib.format: ast.literal_eval);
    # literal_eval accepts Python literals only and never runs code.
    header = ast.literal_eval(text)
    if not isinstance(header, dict) or "descr" not in header:
        msg = "header is not a dict with a 'descr' key"
        raise ValueError(msg)
    return header


def _has_object_dtype(descr: object) -> bool:
    """Whether a NumPy ``descr`` (string or structured list) contains an object field."""
    if isinstance(descr, str):
        return _NPY_OBJECT_KIND in descr
    if isinstance(descr, list | tuple):
        return any(_has_object_dtype(item) for item in descr)
    return False
