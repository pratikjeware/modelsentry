"""Validate safetensors headers without trusting any length or offset in them.

Safetensors holds no code, so the risk is a *malformed* file: a header whose lengths
or offsets point outside the file can crash or over-read a naive parser, and tensors
that overlap or leave gaps can smuggle data or make two parsers disagree. The checks
mirror ``SafeTensors::read_metadata`` and ``Metadata::validate`` of the reference
implementation (huggingface/safetensors, ``tensor.rs``, checked at commit 8265111):

* the 8-byte little-endian header length is at most 100 MB and inside the file;
* the header is a UTF-8 JSON object; ``__metadata__`` maps strings to strings;
* every tensor has a known dtype, a non-negative integer shape and data offsets whose
  span equals ``product(shape) * dtype size``;
* sorted by offset, the tensors are contiguous and cover the data buffer exactly.

Duplicate JSON keys are reported as well, because parsers differ in which one wins.
"""

import json
import math
import struct
from dataclasses import dataclass
from typing import BinaryIO

from modelsentry.findings import Finding
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.sniff import SAFETENSORS_MAX_HEADER
from modelsentry.models.text import shorten
from modelsentry.rules import ST_INCONSISTENT, ST_OUT_OF_BOUNDS

_LENGTH_BYTES = 8
_METADATA_KEY = "__metadata__"
_OFFSET_PAIR = 2
_BITS = {
    "F4": 4,
    "F6_E2M3": 6,
    "F6_E3M2": 6,
    **dict.fromkeys(
        ("BOOL", "U8", "I8", "F8_E5M2", "F8_E4M3", "F8_E8M0", "F8_E4M3FNUZ", "F8_E5M2FNUZ"), 8
    ),
    **dict.fromkeys(("I16", "U16", "F16", "BF16"), 16),
    **dict.fromkeys(("I32", "U32", "F32"), 32),
    **dict.fromkeys(("C64", "F64", "I64", "U64"), 64),
}
_MAX_REPORTED = 20


class _HeaderError(ValueError):
    """The header does not follow the format."""


@dataclass(frozen=True, slots=True)
class _Tensor:
    name: str
    begin: int
    end: int
    nbytes: int


def scan_safetensors(handle: BinaryIO, size: int, ctx: StreamContext) -> list[Finding]:
    """Check one safetensors file.

    Args:
        handle: Seekable file, read from the start.
        size: File size in bytes.
        ctx: Location and limits.

    Returns:
        ``MS-ST-001`` for lengths or offsets outside the file and ``MS-ST-002`` for any
        other violation; empty for a well-formed file.
    """
    handle.seek(0)
    (length,) = struct.unpack("<Q", handle.read(_LENGTH_BYTES))
    available = size - _LENGTH_BYTES
    if length > min(available, SAFETENSORS_MAX_HEADER):
        bound = "the file" if length > available else f"the {SAFETENSORS_MAX_HEADER}-byte limit"
        message = f"declared header length {length} exceeds {bound}"
        return [ctx.finding(ST_OUT_OF_BOUNDS, message, 0, header_length=str(length))]
    try:
        tensors = _parse_header(handle.read(length))
    except (ValueError, RecursionError) as exc:
        reason = shorten(str(exc))
        return [ctx.finding(ST_INCONSISTENT, f"invalid header: {reason}", 8, error=reason)]
    return _layout_findings(tensors, available - length, ctx)


def _parse_header(raw: bytes) -> list[_Tensor]:
    header = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(header, dict):
        msg = "not a JSON object"
        raise _HeaderError(msg)
    metadata = header.pop(_METADATA_KEY, {})
    if not isinstance(metadata, dict) or not all(isinstance(v, str) for v in metadata.values()):
        msg = f"{_METADATA_KEY} is not a map of strings"
        raise _HeaderError(msg)
    return [_parse_tensor(name, info) for name, info in header.items()]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        msg = "duplicate JSON key"
        raise _HeaderError(msg)
    return result


def _parse_tensor(name: str, info: object) -> _Tensor:
    if not isinstance(info, dict):
        msg = f"tensor {name!r} is not an object"
        raise _HeaderError(msg)
    bits = _BITS.get(str(info.get("dtype")))
    if bits is None:
        msg = f"tensor {name!r} has unknown dtype {info.get('dtype')!r}"
        raise _HeaderError(msg)
    shape = _naturals(info.get("shape"))
    offsets = _naturals(info.get("data_offsets"))
    if shape is None or offsets is None or len(offsets) != _OFFSET_PAIR:
        msg = f"tensor {name!r} has an invalid shape or data_offsets"
        raise _HeaderError(msg)
    total_bits = math.prod(shape) * bits
    if total_bits % 8:
        msg = f"tensor {name!r} does not end on a byte boundary"
        raise _HeaderError(msg)
    return _Tensor(name, offsets[0], offsets[1], total_bits // 8)


def _naturals(value: object) -> list[int] | None:
    """Return ``value`` if it is a list of unsigned 64-bit integers."""
    if isinstance(value, list) and all(type(v) is int and 0 <= v < 2**64 for v in value):
        return value
    return None


def _layout_findings(tensors: list[_Tensor], buffer: int, ctx: StreamContext) -> list[Finding]:
    findings: list[Finding] = []
    expected = 0
    for tensor in sorted(tensors, key=lambda t: (t.begin, t.end)):
        span = f"[{tensor.begin}, {tensor.end}]"
        label = f"tensor {shorten(tensor.name)!r} at {span}"
        if tensor.end > buffer:
            message = f"{label} lies outside the {buffer}-byte data buffer"
            findings.append(ctx.finding(ST_OUT_OF_BOUNDS, message, tensor=shorten(tensor.name)))
        elif problem := _tensor_problem(tensor, expected):
            message = f"{label} {problem}"
            findings.append(ctx.finding(ST_INCONSISTENT, message, tensor=shorten(tensor.name)))
        expected = max(expected, tensor.end)
        if len(findings) >= _MAX_REPORTED:
            return findings
    if expected < buffer:
        message = f"{buffer - expected} bytes after the last tensor belong to no tensor"
        findings.append(ctx.finding(ST_INCONSISTENT, message))
    return findings


def _tensor_problem(tensor: _Tensor, expected_begin: int) -> str | None:
    if tensor.end < tensor.begin:
        return "ends before it begins"
    if tensor.begin < expected_begin:
        return "overlaps another tensor"
    if tensor.begin > expected_begin:
        return f"leaves a gap of {tensor.begin - expected_begin} bytes before it"
    if tensor.end - tensor.begin != tensor.nbytes:
        return f"does not match its shape and dtype ({tensor.nbytes} bytes)"
    return None
