"""Read GGUF metadata and analyse the chat templates it carries.

A GGUF file starts with ``GGUF``, a ``uint32`` version, a ``uint64`` tensor count and
a ``uint64`` key/value count, followed by the typed key/value pairs (ggml
``docs/gguf.md``, checked at commit 1b7fc2e). The metadata is decoded as a stream, so
neither tensor data nor large token arrays are ever held in memory and forged counts
or lengths run into the reader's limits instead of allocating.

Every string stored under ``tokenizer.chat_template`` or
``tokenizer.chat_template.<name>`` is handed to the Jinja analyzer
(:mod:`modelsentry.models.jinja_scan`), including duplicates of the same key. Versions
2 and 3 are supported in both byte orders; llama.cpp rejects version 1.
"""

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import IntEnum

from modelsentry.findings import Finding
from modelsentry.models.errors import LimitExceededError, StreamReadError
from modelsentry.models.jinja_scan import MAX_TEMPLATE_BYTES, scan_template
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.streams import BoundedReader
from modelsentry.models.text import shorten
from modelsentry.rules import FMT_MALFORMED_CONTAINER, SCAN_LIMIT

_MAGIC = b"GGUF"
_VERSIONS = frozenset({2, 3})
_MAX_KEY_BYTES = 65535  # The specification caps keys at 2**16 - 1 bytes.
_MAX_ARRAY_DEPTH = 8
_TEMPLATE_KEY = "tokenizer.chat_template"
_SKIP_CHUNK = 1024 * 1024


class _ValueType(IntEnum):
    """``gguf_metadata_value_type`` members that are not fixed-size scalars."""

    STRING = 8
    ARRAY = 9


_SCALAR_BYTES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}


class _MalformedGgufError(ValueError):
    """The metadata does not follow the GGUF specification."""


@dataclass
class _MetadataReader:
    """Streaming decoder for the metadata section."""

    reader: BoundedReader
    max_values: int
    order: str = "<"
    values: int = field(default=0)

    def header(self) -> int:
        """Check magic and version, set the byte order and return the pair count."""
        if self._exact(len(_MAGIC)) != _MAGIC:
            msg = "missing GGUF magic"
            raise _MalformedGgufError(msg)
        raw_version = self._exact(4)
        for order in "<>":
            (version,) = struct.unpack(f"{order}I", raw_version)
            if version in _VERSIONS:
                self.order = order
                self._number("Q")  # Tensor count: tensor data is not analysed.
                return self._number("Q")
        msg = f"unsupported GGUF version {struct.unpack('<I', raw_version)[0]}"
        raise _MalformedGgufError(msg)

    def templates(self, pairs: int) -> Iterator[tuple[str, int, bytes]]:
        """Yield ``(key, offset, raw template)`` for each chat template."""
        for _ in range(pairs):
            key = self._string(_MAX_KEY_BYTES, "key").decode("utf-8", errors="replace")
            value_type = self._number("I")
            is_template = key == _TEMPLATE_KEY or key.startswith(f"{_TEMPLATE_KEY}.")
            if is_template and value_type == _ValueType.STRING:
                self._count()
                offset = self.reader.tell() + struct.calcsize("<Q")
                yield key, offset, self._string(MAX_TEMPLATE_BYTES, "chat template")
            else:
                self._skip_value(value_type, 0)

    def _skip_value(self, value_type: int, depth: int) -> None:
        self._count()
        if value_type in _SCALAR_BYTES:
            self._skip(_SCALAR_BYTES[value_type])
        elif value_type == _ValueType.STRING:
            self._skip(self._number("Q"))
        elif value_type == _ValueType.ARRAY:
            self._skip_array(depth)
        else:
            msg = f"unknown value type {value_type}"
            raise _MalformedGgufError(msg)

    def _skip_array(self, depth: int) -> None:
        if depth >= _MAX_ARRAY_DEPTH:
            msg = f"metadata array nesting limit of {_MAX_ARRAY_DEPTH} reached"
            raise LimitExceededError(msg)
        item_type, length = self._number("I"), self._number("Q")
        if item_type in _SCALAR_BYTES:
            self._skip(_SCALAR_BYTES[item_type] * length)
            return
        for _ in range(length):
            self._skip_value(item_type, depth + 1)

    def _count(self) -> None:
        self.values += 1
        if self.values > self.max_values:
            msg = f"limit of {self.max_values} metadata values reached"
            raise LimitExceededError(msg)

    def _string(self, limit: int, what: str) -> bytes:
        length = self._number("Q")
        if length > limit:
            msg = f"{what} of {length} bytes exceeds the limit of {limit} bytes"
            raise LimitExceededError(msg)
        return self._exact(length)

    def _number(self, code: str) -> int:
        layout = f"{self.order}{code}"
        (value,) = struct.unpack(layout, self._exact(struct.calcsize(layout)))
        return int(value)

    def _exact(self, count: int) -> bytes:
        data = self.reader.read(count)
        if len(data) != count:
            msg = "truncated metadata"
            raise _MalformedGgufError(msg)
        return data

    def _skip(self, count: int) -> None:
        while count > 0:
            step = min(count, _SKIP_CHUNK)
            self._exact(step)
            count -= step


def scan_gguf(reader: BoundedReader, ctx: StreamContext) -> list[Finding]:
    """Analyse one GGUF file.

    Args:
        reader: Positioned at the start of the file.
        ctx: Location and limits.

    Returns:
        Findings for every chat template, plus ``MS-FMT-003`` or ``MS-SCAN-001`` if the
        metadata is malformed or exceeds a limit.
    """
    metadata = _MetadataReader(reader, ctx.limits.max_opcodes)
    findings: list[Finding] = []
    try:
        for key, offset, raw in metadata.templates(metadata.header()):
            source = raw.decode("utf-8", errors="replace")
            findings.extend(scan_template(source, ctx.nested(shorten(key)), offset))
    except LimitExceededError as exc:
        findings.append(ctx.finding(SCAN_LIMIT, str(exc), reader.tell()))
    except (_MalformedGgufError, StreamReadError) as exc:
        message = f"malformed GGUF: {exc}"
        findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, message, reader.tell()))
    return findings
