r"""Identify an artifact's format from its leading bytes (magic numbers).

File extensions are attacker-controlled and often generic (``.bin``, ``.pt``), so the
scanner dispatches on content only. Magic numbers were checked against:

* zip: APPNOTE.TXT 6.3.10 local file header ``PK\x03\x04`` (``PK\x05\x06`` for an
  empty archive);
* pickle: CPython ``Lib/pickletools.py`` (``PROTO`` opcode ``\x80`` + protocol 2-5);
* HDF5: HDF5 file format specification, superblock signature ``\x89HDF\r\n\x1a\n``;
* GGUF: llama.cpp ``docs/gguf.md`` magic ``GGUF``;
* NumPy: ``numpy/lib/format.py`` magic ``\x93NUMPY``;
* gzip RFC 1952 (``\x1f\x8b``), zlib RFC 1950 (CMF/FLG check), bz2 (``BZh``), xz
  (``\xfd7zXZ\x00``), LZ4 frame (``\x04\x22\x4d\x18``);
* tar: POSIX ustar magic at offset 257;
* safetensors: little-endian u64 header length followed by ``{``. A length above the
  format's 100 MB cap is still recognised when the JSON looks like a tensor table, so
  that a forged length is reported instead of hiding the file.

ONNX is a bare protobuf without a magic number; :mod:`modelsentry.models.onnx_scan`
recognises it by structure. Protocol 0 and 1 pickles have no magic number either; the
scanner tries files of unknown format as pickles (see :mod:`modelsentry.models.scanner`).
"""

from enum import StrEnum

SNIFF_BYTES = 512
"""How many leading bytes :func:`sniff` needs to recognise every format."""

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
"""HDF5 superblock signature (at offset 0, or after a user block)."""

_ZLIB_DEFLATE = 8
_ZLIB_MAX_WINDOW = 7
_ZLIB_FCHECK = 31
_TAR_MAGIC_OFFSET = 257
_SAFETENSORS_MIN_HEADER = 2
SAFETENSORS_MAX_HEADER = 100_000_000
"""``MAX_HEADER_SIZE`` of the reference implementation (safetensors 0.8.0, tensor.rs)."""
_PICKLE_PROTOCOLS = range(2, 6)
_PROTO_OPCODE = 0x80
_SAFETENSORS_PREFIX = 9  # 8-byte header length + first JSON byte
_SAFETENSORS_KEYS = (b'"dtype"', b'"data_offsets"', b'"__metadata__"')


class Kind(StrEnum):
    """Formats recognised by :func:`sniff`."""

    PICKLE = "pickle"
    ZIP = "zip"
    TAR = "tar"
    NUMPY = "numpy"
    GZIP = "gzip"
    ZLIB = "zlib"
    BZ2 = "bz2"
    XZ = "xz"
    LZ4 = "lz4"
    HDF5 = "hdf5"
    GGUF = "gguf"
    SAFETENSORS = "safetensors"
    ONNX = "onnx"
    UNKNOWN = "unknown"


_MAGICS: tuple[tuple[bytes, Kind], ...] = (
    (b"PK\x03\x04", Kind.ZIP),
    (b"PK\x05\x06", Kind.ZIP),
    (HDF5_MAGIC, Kind.HDF5),
    (b"GGUF", Kind.GGUF),
    (b"\x93NUMPY", Kind.NUMPY),
    (b"\x1f\x8b", Kind.GZIP),
    (b"BZh", Kind.BZ2),
    (b"\xfd7zXZ\x00", Kind.XZ),
    (b"\x04\x22\x4d\x18", Kind.LZ4),
)


def sniff(header: bytes) -> Kind:
    r"""Return the format of a file whose first bytes are ``header``.

    Args:
        header: At least the first :data:`SNIFF_BYTES` bytes of the file (fewer if
            the file is shorter).

    Returns:
        The detected :class:`Kind`, or ``Kind.UNKNOWN``.

    Example:
        >>> sniff(b"\x80\x04\x95")
        <Kind.PICKLE: 'pickle'>
        >>> sniff(b"PK\x03\x04rest")
        <Kind.ZIP: 'zip'>
        >>> sniff(b"plain text")
        <Kind.UNKNOWN: 'unknown'>
    """
    for magic, kind in _MAGICS:
        if header.startswith(magic):
            return kind
    if header[:1] == bytes([_PROTO_OPCODE]) and header[1:2] and header[1] in _PICKLE_PROTOCOLS:
        return Kind.PICKLE
    if _is_zlib(header):
        return Kind.ZLIB
    if header[_TAR_MAGIC_OFFSET : _TAR_MAGIC_OFFSET + 5] == b"ustar":
        return Kind.TAR
    if _is_safetensors(header):
        return Kind.SAFETENSORS
    return Kind.UNKNOWN


def _is_zlib(header: bytes) -> bool:
    """RFC 1950: deflate method, window <= 32 KiB and ``(CMF*256 + FLG) % 31 == 0``."""
    if len(header) < len(b"CF"):
        return False
    cmf, flg = header[0], header[1]
    method, window = cmf & 0x0F, cmf >> 4
    checksum_ok = (cmf * 256 + flg) % _ZLIB_FCHECK == 0
    return method == _ZLIB_DEFLATE and window <= _ZLIB_MAX_WINDOW and checksum_ok


def _is_safetensors(header: bytes) -> bool:
    """Little-endian u64 JSON length, then a JSON object starting with ``{``."""
    if len(header) < _SAFETENSORS_PREFIX or header[8:9] != b"{":
        return False
    length = int.from_bytes(header[:8], "little")
    if length > SAFETENSORS_MAX_HEADER:
        return any(key in header for key in _SAFETENSORS_KEYS)
    return length >= _SAFETENSORS_MIN_HEADER
