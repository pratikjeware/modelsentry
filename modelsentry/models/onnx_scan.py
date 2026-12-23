"""Check ONNX graphs for file access outside the model and for native custom operators.

An ONNX model is a protobuf ``ModelProto``. Two things in it matter for security:

* **External data.** A tensor may keep its bytes in another file named by
  ``external_data["location"]``, relative to the model. Runtimes that did not confine
  that path let a model read any file (CVE-2022-25882, CVE-2024-27318).
* **Custom operator domains.** Operators outside the standard domains only run when the
  user loads the native library or Python code that implements them.

The protobuf wire format is walked directly (ADR 0006): only the message types that can
contain nodes and tensors are descended into, and tensor payloads are skipped by
seeking, so a multi-gigabyte model needs almost no memory. Field numbers come from
``onnx/onnx-ml.proto`` (onnx commit ad0329d) and are checked against the ``onnx`` package
in the tests. ONNX has no magic number, so :func:`is_onnx` recognises a file by its
structure: a well-formed protobuf message with a well-formed graph.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import BinaryIO

from modelsentry.findings import Finding
from modelsentry.models.errors import LimitExceededError
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.text import shorten
from modelsentry.rules import (
    FMT_MALFORMED_CONTAINER,
    ONNX_CUSTOM_DOMAIN,
    ONNX_EXTERNAL_PATH,
    SCAN_LIMIT,
)

_VARINT, _FIXED64, _LENGTH, _GROUP_START, _GROUP_END, _FIXED32 = range(6)
_CONTINUATION = 0x80
_MAX_VARINT_BYTES = 10
_HEADER_BYTES = 2 * _MAX_VARINT_BYTES
_MAX_FIELD_NUMBER = 2**29 - 1
_MAX_STRING = 4096  # PATH_MAX on Linux: a longer path cannot be opened.
_MAX_MESSAGE_DEPTH = 100  # The protobuf parsers' own default recursion limit.
_STANDARD_DOMAINS = frozenset(
    {
        "",
        "ai.onnx",
        "ai.onnx.ml",
        "ai.onnx.training",
        "ai.onnx.preview",
        "ai.onnx.preview.training",
        # Contributed operators compiled into ONNX Runtime itself.
        "com.microsoft",
        "com.microsoft.nchwc",
    }
)
_ABSOLUTE = re.compile(r"/|[A-Za-z]:|[A-Za-z][A-Za-z0-9+.-]*://")


class _Msg(Enum):
    """Message types that can contain nodes or tensors."""

    MODEL = auto()
    GRAPH = auto()
    NODE = auto()
    ATTRIBUTE = auto()
    TENSOR = auto()
    SPARSE_TENSOR = auto()
    TRAINING = auto()
    FUNCTION = auto()


_CHILDREN: dict[_Msg, dict[int, _Msg]] = {
    _Msg.MODEL: {7: _Msg.GRAPH, 20: _Msg.TRAINING, 25: _Msg.FUNCTION},
    _Msg.GRAPH: {1: _Msg.NODE, 5: _Msg.TENSOR, 15: _Msg.SPARSE_TENSOR},
    _Msg.NODE: {5: _Msg.ATTRIBUTE},
    _Msg.ATTRIBUTE: {
        5: _Msg.TENSOR,
        6: _Msg.GRAPH,
        10: _Msg.TENSOR,
        11: _Msg.GRAPH,
        22: _Msg.SPARSE_TENSOR,
        23: _Msg.SPARSE_TENSOR,
    },
    _Msg.TENSOR: {},
    _Msg.SPARSE_TENSOR: {1: _Msg.TENSOR, 2: _Msg.TENSOR},
    _Msg.TRAINING: {1: _Msg.GRAPH, 2: _Msg.GRAPH},
    _Msg.FUNCTION: {7: _Msg.NODE, 11: _Msg.ATTRIBUTE},
}
_MODEL_GRAPH = 7
_NODE_OP_TYPE, _NODE_DOMAIN = 4, 7
_FUNCTION_NAME, _FUNCTION_DOMAIN = 1, 10
_TENSOR_EXTERNAL_DATA = 13
_ENTRY_KEY, _ENTRY_VALUE = 1, 2


class _WireError(ValueError):
    """The bytes are not a valid protobuf message."""


@dataclass(frozen=True, slots=True)
class _Field:
    number: int
    wire_type: int
    start: int
    end: int


@dataclass
class _WireReader:
    """Iterate over protobuf fields in a seekable file."""

    handle: BinaryIO
    max_fields: int
    count: int = 0

    def fields(self, start: int, end: int) -> Iterator[_Field]:
        """Yield the fields between two offsets.

        Raises:
            _WireError: If the range is not a sequence of complete fields.
            LimitExceededError: If more than ``max_fields`` fields were read in total.
        """
        position = start
        open_groups: list[int] = []
        while position < end:
            self._count()
            item = self._field(position, end)
            position = item.end
            if item.wire_type == _GROUP_START:
                open_groups.append(item.number)
            elif item.wire_type == _GROUP_END:
                if not open_groups or open_groups.pop() != item.number:
                    msg = f"unbalanced group at offset {item.start}"
                    raise _WireError(msg)
            elif not open_groups:
                yield item
        if open_groups:
            msg = f"unterminated group {open_groups[-1]}"
            raise _WireError(msg)

    def text(self, item: _Field) -> str:
        """Decode a string field, cut to :data:`_MAX_STRING` bytes."""
        self.handle.seek(item.start)
        raw = self.handle.read(min(item.end - item.start, _MAX_STRING))
        return raw.decode("utf-8", errors="replace")

    def _count(self) -> None:
        self.count += 1
        if self.count > self.max_fields:
            msg = f"limit of {self.max_fields} protobuf fields reached"
            raise LimitExceededError(msg)

    def _field(self, position: int, end: int) -> _Field:
        self.handle.seek(position)
        header = self.handle.read(min(_HEADER_BYTES, end - position))
        tag, used = _varint(header, 0, position)
        number, wire_type = tag >> 3, tag & 7
        if not 0 < number <= _MAX_FIELD_NUMBER:
            msg = f"invalid field number at offset {position}"
            raise _WireError(msg)
        start = position + used
        if wire_type == _VARINT:
            stop = position + _varint(header, used, position)[1]
        elif wire_type == _LENGTH:
            length, used = _varint(header, used, position)
            start = position + used
            stop = start + length
        elif wire_type in _FIXED_SIZES:
            stop = start + _FIXED_SIZES[wire_type]
        else:
            msg = f"invalid wire type {wire_type} at offset {position}"
            raise _WireError(msg)
        if stop > end:
            msg = f"field at offset {position} runs past the end of its message"
            raise _WireError(msg)
        return _Field(number, wire_type, start, stop)


_FIXED_SIZES = {_FIXED64: 8, _FIXED32: 4, _GROUP_START: 0, _GROUP_END: 0}


def _varint(data: bytes, index: int, position: int) -> tuple[int, int]:
    """Decode the varint at ``data[index]``; return the value and the next index."""
    value = 0
    for count, byte in enumerate(data[index : index + _MAX_VARINT_BYTES]):
        value |= (byte & 0x7F) << (7 * count)
        if not byte & _CONTINUATION:
            return value, index + count + 1
    msg = f"invalid varint at offset {position}"
    raise _WireError(msg)


def is_onnx(handle: BinaryIO, size: int, max_fields: int) -> bool:
    """Whether the file is structurally an ONNX model.

    Args:
        handle: Seekable file.
        size: File size in bytes.
        max_fields: Field budget; a file that exceeds it is treated as ONNX so that the
            full analysis reports the limit.
    """
    reader = _WireReader(handle, max_fields)
    try:
        graphs = [
            item
            for item in reader.fields(0, size)
            if item.number == _MODEL_GRAPH and item.wire_type == _LENGTH
        ]
        for graph in graphs:
            for _ in reader.fields(graph.start, graph.end):
                pass
    except LimitExceededError:
        return True
    except _WireError:
        return False
    return bool(graphs)


@dataclass
class _GraphWalk:
    """Collect what the findings need from every nested message."""

    reader: _WireReader
    locations: dict[str, int] = field(default_factory=dict)
    operators: dict[tuple[str, str], int] = field(default_factory=dict)
    functions: set[tuple[str, str]] = field(default_factory=set)

    def visit(self, kind: _Msg, start: int, end: int, depth: int = 0) -> None:
        """Walk one message of type ``kind``."""
        if depth > _MAX_MESSAGE_DEPTH:
            msg = f"protobuf nesting limit of {_MAX_MESSAGE_DEPTH} reached"
            raise LimitExceededError(msg)
        strings: dict[int, str] = {}
        wanted = _STRING_FIELDS.get(kind, ())
        for item in self.reader.fields(start, end):
            if item.wire_type != _LENGTH:
                continue
            child = _CHILDREN[kind].get(item.number)
            if child is not None:
                self.visit(child, item.start, item.end, depth + 1)
            elif item.number in wanted:
                strings[item.number] = self.reader.text(item)
            elif kind is _Msg.TENSOR and item.number == _TENSOR_EXTERNAL_DATA:
                self._external_entry(item)
        if kind is _Msg.NODE:
            operator = (strings.get(_NODE_DOMAIN, ""), strings.get(_NODE_OP_TYPE, ""))
            self.operators.setdefault(operator, start)
        elif kind is _Msg.FUNCTION:
            domain = strings.get(_FUNCTION_DOMAIN, "")
            self.functions.add((domain, strings.get(_FUNCTION_NAME, "")))

    def _external_entry(self, entry: _Field) -> None:
        texts = {
            item.number: self.reader.text(item)
            for item in self.reader.fields(entry.start, entry.end)
            if item.wire_type == _LENGTH and item.number in {_ENTRY_KEY, _ENTRY_VALUE}
        }
        if texts.get(_ENTRY_KEY) == "location":
            self.locations.setdefault(texts.get(_ENTRY_VALUE, ""), entry.start)


_STRING_FIELDS: dict[_Msg, tuple[int, ...]] = {
    _Msg.NODE: (_NODE_OP_TYPE, _NODE_DOMAIN),
    _Msg.FUNCTION: (_FUNCTION_NAME, _FUNCTION_DOMAIN),
}


def scan_onnx(handle: BinaryIO, size: int, ctx: StreamContext) -> list[Finding]:
    """Analyse one ONNX model.

    Args:
        handle: Seekable file.
        size: File size in bytes.
        ctx: Location and limits.

    Returns:
        ``MS-ONNX-001`` per escaping external data path, ``MS-ONNX-002`` per custom
        domain, and ``MS-FMT-003`` or ``MS-SCAN-001`` if the walk could not finish.
    """
    walk = _GraphWalk(_WireReader(handle, ctx.limits.max_opcodes))
    problems: list[Finding] = []
    try:
        walk.visit(_Msg.MODEL, 0, size)
    except LimitExceededError as exc:
        problems.append(ctx.finding(SCAN_LIMIT, str(exc)))
    except _WireError as exc:
        problems.append(ctx.finding(FMT_MALFORMED_CONTAINER, f"malformed ONNX: {exc}"))
    return [*_path_findings(walk, ctx), *_domain_findings(walk, ctx), *problems]


def _escapes(location: str) -> bool:
    """Whether an external data location can leave the model's directory."""
    path = location.replace("\\", "/")
    return bool(_ABSOLUTE.match(path)) or ".." in path.split("/") or "\0" in path


def _path_findings(walk: _GraphWalk, ctx: StreamContext) -> list[Finding]:
    return [
        ctx.finding(
            ONNX_EXTERNAL_PATH,
            f"tensor data is read from {shorten(location)!r}, outside the model directory",
            offset,
            location=shorten(location),
        )
        for location, offset in walk.locations.items()
        if _escapes(location)
    ]


def _domain_findings(walk: _GraphWalk, ctx: StreamContext) -> list[Finding]:
    """One finding per custom domain, ignoring functions defined inside the model."""
    custom: dict[str, dict[str, int]] = {}
    for (domain, operator), offset in walk.operators.items():
        if domain not in _STANDARD_DOMAINS and (domain, operator) not in walk.functions:
            custom.setdefault(domain, {})[operator] = offset
    return [
        ctx.finding(
            ONNX_CUSTOM_DOMAIN,
            f"custom operator domain {shorten(domain)!r}: {shorten(', '.join(sorted(operators)))}",
            min(operators.values()),
            domain=shorten(domain),
        )
        for domain, operators in custom.items()
    ]
