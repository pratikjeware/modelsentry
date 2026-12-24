"""Scan model files: detect the format, unwrap containers, run the right analyzer.

Pickle carriers (layouts checked against the writers' source, see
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

Other formats:

* Keras: ``config.json`` and ``*.h5`` members of a ``.keras`` zip, and HDF5 files
  (:mod:`.keras_scan`);
* GGUF metadata and chat templates (:mod:`.gguf_scan`), safetensors headers
  (:mod:`.safetensors_scan`) and ONNX graphs (:mod:`.onnx_scan`).

Files of unknown format are tried as the formats that have no magic number at offset 0:
ONNX, HDF5 behind a user block, zip archives with leading data (``zipfile`` and Keras
accept both) and protocol 0/1 pickles. The YARA rules (:mod:`modelsentry.yara.engine`)
run on every file, archive member and decompressed stream that is analysed as a pickle,
array or configuration, and on every file that is not a container. Nothing is ever loaded,
unpickled, rendered or extracted to disk.
"""

import ast
import bz2
import copy
import gzip
import io
import lzma
import os
import struct
import tarfile
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, BinaryIO, cast

from modelsentry.findings import Finding, ScanResult, Severity
from modelsentry.models.errors import LimitExceededError, StreamReadError
from modelsentry.models.gguf_scan import scan_gguf
from modelsentry.models.keras_scan import MAX_CONFIG_BYTES, scan_hdf5, scan_keras_config
from modelsentry.models.limits import ScanLimits
from modelsentry.models.onnx_scan import is_onnx, scan_onnx
from modelsentry.models.pickle_scan import StreamContext, scan_pickles
from modelsentry.models.policy import PicklePolicy, default_policy
from modelsentry.models.safetensors_scan import scan_safetensors
from modelsentry.models.sniff import HDF5_MAGIC, SNIFF_BYTES, Kind, sniff
from modelsentry.models.streams import BinarySource, BoundedReader, ChecksumReader, ZlibReader
from modelsentry.rules import (
    FMT_MALFORMED_CONTAINER,
    FMT_NOT_ANALYSED,
    FMT_UNSUPPORTED_COMPRESSION,
    SCAN_LIMIT,
    SCAN_UNREADABLE,
)
from modelsentry.yara.engine import SignatureEngine, default_engine

_PICKLE_SUFFIXES = (".pkl", ".pickle")
_NPY_SUFFIX = ".npy"
_HDF5_SUFFIXES = (".h5", ".hdf5")
_KERAS_CONFIG = "config.json"
_MAX_COMPRESSED_HDF5 = 256 * 1024 * 1024
# https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md: a pointer starts with its version
# and is smaller than 1024 bytes.
_LFS_POINTER = b"version https://git-lfs.github.com/spec/"
_LFS_MAX_POINTER = 1024
_FIRST_USER_BLOCK = 512
_NPY_MAGIC = b"\x93NUMPY"
_NPY_PREFIX = 8  # magic (6 bytes) + major + minor version
_NPY_HEADER_LENGTH = {1: "<H", 2: "<I", 3: "<I"}
_NPY_MAX_HEADER = 1024 * 1024
_NPY_OBJECT_KIND = "O"
_NPY_UTF8_VERSION = 3  # Format 3.0 headers are UTF-8; 1.0 and 2.0 are latin-1.
_COMPRESSIONS = frozenset({Kind.GZIP, Kind.ZLIB, Kind.BZ2, Kind.XZ})
_ZIP_OPEN_ERRORS = (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, OSError)


type _Findings = list[Finding]


@dataclass(frozen=True, slots=True)
class Scanner:
    r"""Scan files with one policy, one set of limits and one set of signatures.

    Attributes:
        policy: Pickle import policy (its deny list also applies to Keras configs).
        limits: Resource limits.
        signatures: YARA rules, or ``None`` to run the analyzers only.

    Example:
        >>> import tempfile, pathlib
        >>> with tempfile.TemporaryDirectory() as tmp:
        ...     path = pathlib.Path(tmp, "m.pkl")
        ...     _ = path.write_bytes(b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R.")
        ...     result = Scanner().scan_file(path)
        >>> result.artifact_format, [finding.rule_id for finding in result.findings]
        ('pickle', ['MS-PKL-001', 'MS-YAR-001'])
    """

    policy: PicklePolicy = field(default_factory=default_policy)
    limits: ScanLimits = field(default_factory=ScanLimits)
    signatures: SignatureEngine | None = field(default_factory=default_engine)

    def scan_file(self, path: Path) -> ScanResult:
        """Scan one file; problems with the file are findings, never exceptions."""
        ctx = StreamContext(str(path), None, self.policy, self.limits)
        if not path.is_file():
            return _unreadable(ctx, "not a regular file")
        try:
            with path.open("rb") as handle:
                label, findings = _FileScan(handle, ctx, self.signatures).run()
        except OSError as exc:
            return _unreadable(ctx, f"could not be read: {exc.strerror or exc}")
        return ScanResult(str(path), label, tuple(findings))

    def scan_paths(self, paths: Iterable[Path]) -> list[ScanResult]:
        """Scan files and, recursively, the files inside directories (sorted)."""
        return [self.scan_file(path) for path in iter_files(paths)]


def is_analysed(result: ScanResult) -> bool:
    """Whether an analyzer looked at the file, or should have (a file it could not read).

    ``False`` for files that are no models, whose only finding says so. It depends on the
    content and never on the file name, which an attacker chooses.
    """
    rule_ids = {finding.rule_id for finding in result.findings}
    return rule_ids != {FMT_NOT_ANALYSED.rule_id}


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


@dataclass
class _FileScan:
    """The scan of one open file."""

    handle: BinaryIO
    ctx: StreamContext
    signatures: SignatureEngine | None

    def run(self) -> tuple[str, _Findings]:
        """Detect the format and return its label and the findings."""
        head = self.handle.read(SNIFF_BYTES)
        if head.startswith(_LFS_POINTER) and self._size() < _LFS_MAX_POINTER:
            message = "Git LFS pointer: the file itself was not downloaded (git lfs pull)"
            return "git-lfs-pointer", [
                self.ctx.finding(SCAN_UNREADABLE, message, severity=Severity.HIGH)
            ]
        kind = sniff(head)
        if kind is Kind.ZIP:
            return self._zip()
        if kind is Kind.TAR:
            return "tar", self._tar()
        if kind in _COMPRESSIONS:
            findings = self._compressed(kind)
            # None: not really zlib (a weak 2-byte signature).
            return self._probe(kind) if findings is None else (f"{kind}-compressed", findings)
        label, findings = self._plain(kind)
        return label, [*findings, *self._raw_signatures()]

    def _plain(self, kind: Kind) -> tuple[str, _Findings]:
        """Formats that are analysed as the file's only stream."""
        match kind:
            case Kind.PICKLE:
                found = "pickle", scan_pickles(self._reader(), self.ctx) or []
            case Kind.NUMPY:
                found = "numpy", _scan_npy(self._reader(), self.ctx)
            case Kind.GGUF:
                found = "gguf", scan_gguf(self._reader(), self.ctx)
            case Kind.HDF5:
                found = self._hdf5()
            case Kind.SAFETENSORS:
                found = "safetensors", scan_safetensors(self.handle, self._size(), self.ctx)
            case Kind.LZ4:
                message = "lz4-compressed content was not analysed (no LZ4 support)"
                found = "lz4-compressed", [self.ctx.finding(FMT_UNSUPPORTED_COMPRESSION, message)]
            case _:
                found = self._unknown(kind)
        return found

    def _reader(self) -> BoundedReader:
        self.handle.seek(0)
        return BoundedReader(self.handle, self.ctx.limits.max_stream_bytes, "file size")

    def _size(self) -> int:
        return self.handle.seek(0, io.SEEK_END)

    def _raw_signatures(self) -> _Findings:
        self.handle.seek(0)
        return self._match(self.handle.read(self.ctx.limits.signature_window_bytes), self.ctx)

    def _match(self, data: bytes, ctx: StreamContext) -> _Findings:
        return self.signatures.scan(data, ctx) if self.signatures else []

    def _hdf5(self) -> tuple[str, _Findings]:
        is_model, findings = scan_hdf5(self.handle, self.ctx)
        return "keras-h5" if is_model else "hdf5", findings

    def _probe(self, kind: Kind) -> tuple[str, _Findings]:
        label, findings = self._unknown(kind)
        return label, [*findings, *self._raw_signatures()]

    def _unknown(self, kind: Kind) -> tuple[str, _Findings]:
        """Try the formats that do not start with a magic number.

        A file can satisfy several of them on purpose, so all matches are analysed.
        """
        matches: list[tuple[str, _Findings]] = []
        size = self._size()
        if is_onnx(self.handle, size, self.ctx.limits.max_opcodes):
            matches.append(("onnx", scan_onnx(self.handle, size, self.ctx)))
        if self._has_user_block(size):
            matches.append(self._hdf5())
        if zipfile.is_zipfile(self.handle):
            matches.append(self._zip())
        pickled = scan_pickles(self._reader(), self.ctx, probe=True)
        if pickled is not None:
            matches.append(("pickle", pickled))
        if matches:
            return matches[0][0], [finding for _, found in matches for finding in found]
        if kind is Kind.ZLIB:
            return "zlib", [self.ctx.finding(FMT_MALFORMED_CONTAINER, "malformed zlib stream")]
        return "unknown", [_not_analysed(self.ctx, "unrecognised format")]

    def _has_user_block(self, size: int) -> bool:
        """HDF5 allows leading data of 512 bytes or any larger power of two."""
        offset = _FIRST_USER_BLOCK
        while offset < size:
            self.handle.seek(offset)
            if self.handle.read(len(HDF5_MAGIC)) == HDF5_MAGIC:
                return True
            offset *= 2
        return False

    def _compressed(self, kind: Kind) -> _Findings | None:
        """Analyse the decompressed content; ``None`` if a zlib guess was wrong."""
        nested = self.ctx.nested(f"{kind}-decompressed")
        inner = self._recording(_decompressor(kind, self._reader()), f"decompressed {kind} size")
        try:
            head = inner.peek(SNIFF_BYTES)
        except StreamReadError as exc:
            if kind is Kind.ZLIB:
                return None
            return [self.ctx.finding(FMT_MALFORMED_CONTAINER, str(exc))]
        inner_kind = sniff(head)
        if inner_kind not in {Kind.PICKLE, Kind.UNKNOWN}:
            findings = [_not_analysed(nested, f"format {inner_kind} inside {kind}")]
        else:
            pickled = scan_pickles(inner, nested, probe=inner_kind is Kind.UNKNOWN)
            unrecognised = [_not_analysed(nested, f"unrecognised format inside {kind}")]
            findings = unrecognised if pickled is None else pickled
        return [*findings, *self._match(inner.recorded(), nested)]

    def _recording(self, source: BinarySource, what: str) -> BoundedReader:
        """Bound an inner stream and keep its first bytes for the signatures."""
        limits = self.ctx.limits
        window = limits.signature_window_bytes if self.signatures else 0
        return BoundedReader(source, limits.max_stream_bytes, what, record=window)

    def _zip(self) -> tuple[str, _Findings]:
        try:
            archive = zipfile.ZipFile(self.handle)
        except _ZIP_OPEN_ERRORS as exc:
            return "zip", [self.ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed zip: {exc}")]
        findings: _Findings = []
        labels: set[str] = set()
        with archive:
            members = archive.infolist()
            if len(members) > self.ctx.limits.max_members:
                findings.append(self._member_limit())
            for info in members[: self.ctx.limits.max_members]:
                label, found = self._zip_member(archive, info)
                labels.add(label)
                findings.extend(found)
        for label in ("keras", "torch-zip", "npz"):
            if label in labels:
                return label, findings
        message = "zip archive without model members (.pkl, .npy, .h5 or a Keras config.json)"
        return "zip", [*findings, _not_analysed(self.ctx, message)]

    def _member_limit(self) -> Finding:
        message = f"limit of {self.ctx.limits.max_members} archive members reached"
        return self.ctx.finding(SCAN_LIMIT, message)

    def _zip_member(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[str, _Findings]:
        """Analyse one member; return the archive type it implies (or an empty string)."""
        name = info.filename.lower()
        ctx = self.ctx.nested(info.filename)
        is_config = info.filename == _KERAS_CONFIG
        if not is_config and not name.endswith((*_PICKLE_SUFFIXES, _NPY_SUFFIX, *_HDF5_SUFFIXES)):
            return "", []
        label = "torch-zip"
        if is_config or name.endswith(_HDF5_SUFFIXES):
            label = "keras"
        elif name.endswith(_NPY_SUFFIX):
            label = "npz"
        is_hdf5 = name.endswith(_HDF5_SUFFIXES)
        try:
            with archive.open(info if is_hdf5 else _without_checksum(info)) as member:
                if is_hdf5:
                    return label, self._hdf5_member(member, info, ctx)
                content = ChecksumReader(member)
                reader = self._recording(content, "zip member size")
                if is_config:
                    label, findings = _scan_config_member(reader, ctx)
                elif label == "npz":
                    findings = _scan_npy(reader, ctx)
                else:
                    findings = scan_pickles(reader, ctx) or []
                findings = [*findings, *self._match(reader.recorded(), ctx)]
                if content.size == info.file_size and content.crc != info.CRC:
                    message = "wrong checksum of zip member, which was analysed anyway"
                    findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, message))
                return label, findings
        except LimitExceededError as exc:
            return label, [ctx.finding(SCAN_LIMIT, str(exc))]
        except (*_ZIP_OPEN_ERRORS, StreamReadError) as exc:
            # High, as nothing was analysed, but a less strict reader may still load it.
            message = f"malformed zip member: {exc}"
            return label, [ctx.finding(FMT_MALFORMED_CONTAINER, message, severity=Severity.HIGH)]

    def _hdf5_member(
        self, member: IO[bytes], info: zipfile.ZipInfo, ctx: StreamContext
    ) -> _Findings:
        """Analyse a weights file. HDF5 needs random access.

        Stored members (what Keras writes) are seekable in place; compressed ones are
        decompressed into memory up to a fixed size.
        """
        if info.compress_type == zipfile.ZIP_STORED:
            return scan_hdf5(cast(BinaryIO, member), ctx)[1]
        reader = BoundedReader(member, _MAX_COMPRESSED_HDF5, "compressed HDF5 member size")
        return scan_hdf5(io.BytesIO(reader.read()), ctx)[1]

    def _tar(self) -> _Findings:
        findings: _Findings = []
        self.handle.seek(0)
        try:
            with tarfile.open(fileobj=self.handle, mode="r:") as archive:
                for count, member in enumerate(archive):
                    if count >= self.ctx.limits.max_members:
                        findings.append(self._member_limit())
                        break
                    findings.extend(self._tar_member(archive, member))
        except (tarfile.TarError, StreamReadError) as exc:
            message = f"malformed tar: {exc}"
            findings.append(self.ctx.finding(FMT_MALFORMED_CONTAINER, message))
        return findings

    def _tar_member(self, archive: tarfile.TarFile, member: tarfile.TarInfo) -> _Findings:
        extracted = archive.extractfile(member) if member.isfile() else None
        if extracted is None:
            return []
        ctx = self.ctx.nested(member.name)
        reader = self._recording(extracted, "tar member size")
        if sniff(reader.peek(SNIFF_BYTES)) is not Kind.PICKLE:
            return []
        findings = scan_pickles(reader, ctx) or []
        return [*findings, *self._match(reader.recorded(), ctx)]


def _without_checksum(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    """A copy that ``ZipFile.open`` reads without checking the CRC.

    PyTorch may load such files (CVE-2025-10156), so an error here would hide a payload. Not for
    HDF5 members: zipfile cannot seek without a CRC, and Keras reads them with zipfile too.
    """
    unchecked = copy.copy(info)
    del unchecked.CRC
    return unchecked


def _scan_config_member(reader: BoundedReader, ctx: StreamContext) -> tuple[str, _Findings]:
    """Analyse ``config.json``; other tools use that name, so it may not be Keras."""
    raw = reader.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        message = f"Keras configuration limit of {MAX_CONFIG_BYTES} bytes reached"
        return "keras", [ctx.finding(SCAN_LIMIT, message)]
    report = scan_keras_config(raw, ctx)
    return "keras" if report.objects or report.findings else "", list(report.findings)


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
