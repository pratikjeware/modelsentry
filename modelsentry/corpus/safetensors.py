"""Safetensors writer plus deliberately malformed header variants.

Format (huggingface/safetensors, checked against ``safetensors`` 0.8.0): an 8-byte
little-endian ``uint64`` header length ``N``, ``N`` bytes of UTF-8 JSON mapping tensor
names to ``{"dtype", "shape", "data_offsets": [begin, end]}`` (offsets relative to the
start of the data buffer) plus an optional ``__metadata__`` string map, then the data
buffer. Valid files have contiguous, non-overlapping offsets that cover the buffer
exactly. The malformed variants each break one of these invariants.
"""

import json
import struct
from dataclasses import dataclass
from enum import StrEnum

_DTYPE_SIZE = {"F32": 4, "F16": 2, "BF16": 2, "I64": 8, "U8": 1, "BOOL": 1}
_HEADER_ALIGN = 8


@dataclass(frozen=True, slots=True)
class SafeTensor:
    """A zero-filled tensor to store in a safetensors file.

    Attributes:
        name: Tensor name.
        dtype: Safetensors dtype string, e.g. ``"F32"``.
        shape: Tensor shape.
    """

    name: str
    dtype: str
    shape: tuple[int, ...]

    @property
    def nbytes(self) -> int:
        """Size of the tensor data in bytes."""
        count = 1
        for dim in self.shape:
            count *= dim
        return count * _DTYPE_SIZE[self.dtype]


class Malformation(StrEnum):
    """Ways a corpus safetensors header can be broken."""

    LENGTH_PAST_EOF = "length-past-eof"
    LENGTH_HUGE = "length-huge"
    INVALID_JSON = "invalid-json"
    OVERLAPPING_OFFSETS = "overlapping-offsets"
    OFFSETS_PAST_BUFFER = "offsets-past-buffer"
    SIZE_MISMATCH = "size-mismatch"
    BUFFER_GAP = "buffer-gap"


def _header(tensors: tuple[SafeTensor, ...], metadata: dict[str, str] | None) -> dict[str, object]:
    header: dict[str, object] = {}
    if metadata is not None:
        header["__metadata__"] = metadata
    offset = 0
    for tensor in tensors:
        header[tensor.name] = {
            "dtype": tensor.dtype,
            "shape": list(tensor.shape),
            "data_offsets": [offset, offset + tensor.nbytes],
        }
        offset += tensor.nbytes
    return header


def _pack(header_json: bytes, data: bytes, declared_length: int | None = None) -> bytes:
    padded = header_json + b" " * (-len(header_json) % _HEADER_ALIGN)
    length = len(padded) if declared_length is None else declared_length
    return struct.pack("<Q", length) + padded + data


def safetensors_file(tensors: tuple[SafeTensor, ...], metadata: dict[str, str] | None) -> bytes:
    """Build a valid safetensors file with zero-filled tensors.

    Args:
        tensors: Tensors in buffer order.
        metadata: Optional ``__metadata__`` string map.
    """
    header = json.dumps(_header(tensors, metadata), separators=(",", ":")).encode()
    return _pack(header, bytes(sum(tensor.nbytes for tensor in tensors)))


def malformed_safetensors(kind: Malformation) -> bytes:
    """Build a safetensors file whose header violates one format invariant.

    Args:
        kind: Which invariant to break.
    """
    tensors = (SafeTensor("a", "F32", (2, 2)), SafeTensor("b", "F32", (4,)))
    header = _header(tensors, None)
    data = bytes(32)
    match kind:
        case Malformation.LENGTH_PAST_EOF:
            return _pack(_dump(header), data, declared_length=4096)
        case Malformation.LENGTH_HUGE:
            return _pack(_dump(header), data, declared_length=2**40)
        case Malformation.INVALID_JSON:
            return _pack(b'{"a": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]', data)
        case Malformation.OVERLAPPING_OFFSETS:
            header["b"] = {"dtype": "F32", "shape": [4], "data_offsets": [8, 24]}
            return _pack(_dump(header), bytes(24))
        case Malformation.OFFSETS_PAST_BUFFER:
            header["b"] = {"dtype": "F32", "shape": [4], "data_offsets": [16, 1_048_576]}
        case Malformation.SIZE_MISMATCH:
            header["b"] = {"dtype": "F32", "shape": [64], "data_offsets": [16, 32]}
        case Malformation.BUFFER_GAP:
            data = bytes(48)
    return _pack(_dump(header), data)


def _dump(header: dict[str, object]) -> bytes:
    return json.dumps(header, separators=(",", ":")).encode()
