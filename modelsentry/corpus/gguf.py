"""Minimal GGUF (version 3) writer for metadata-only model files.

Layout follows the GGUF specification (``ggml/docs/gguf.md``) and the reference
``gguf`` Python package 0.19.0 (``gguf/constants.py``): magic ``GGUF``, ``uint32``
version, ``uint64`` tensor count, ``uint64`` key/value count, then each key as a
length-prefixed UTF-8 string followed by a ``uint32`` value type and the value. The
corpus files carry no tensors; they exist to exercise metadata and chat-template
analysis. Templates are stored as plain strings and are never rendered.
"""

import struct
from enum import IntEnum

GGUF_MAGIC = b"GGUF"
GGUF_VERSION = 3
GGUF_ALIGNMENT = 32


class GGUFType(IntEnum):
    """Subset of ``gguf.GGUFValueType`` used by the corpus."""

    UINT32 = 4
    STRING = 8
    ARRAY = 9


type GGUFValue = str | int | list[str]


def _string(text: str) -> bytes:
    data = text.encode("utf-8")
    return struct.pack("<Q", len(data)) + data


def _value(value: GGUFValue) -> bytes:
    match value:
        case str():
            return struct.pack("<I", GGUFType.STRING) + _string(value)
        case int():
            return struct.pack("<II", GGUFType.UINT32, value)
        case list():
            items = b"".join(_string(item) for item in value)
            return struct.pack("<IIQ", GGUFType.ARRAY, GGUFType.STRING, len(value)) + items


def gguf_file(metadata: dict[str, GGUFValue]) -> bytes:
    """Serialise ``metadata`` as a tensor-less GGUF v3 file.

    Args:
        metadata: Key/value pairs in file order. ``str`` values are written as
            ``STRING``, ``int`` as ``UINT32`` and ``list[str]`` as ``ARRAY`` of ``STRING``.

    Returns:
        The file bytes, padded to the default 32-byte alignment.

    Example:
        >>> gguf_file({"general.architecture": "llama"})[:4]
        b'GGUF'
    """
    out = bytearray(GGUF_MAGIC + struct.pack("<IQQ", GGUF_VERSION, 0, len(metadata)))
    for key, value in metadata.items():
        out += _string(key) + _value(value)
    out += bytes(-len(out) % GGUF_ALIGNMENT)
    return bytes(out)
