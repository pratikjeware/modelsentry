"""Bounded, position-tracking readers used to feed ``pickletools.genops``.

``pickletools.genops`` reads with ``read(n)`` and ``readline()`` and asks ``tell()``
for opcode offsets. :class:`BoundedReader` provides exactly that over any binary
source (a file, a zip member, a gzip/bz2/xz stream) while enforcing a byte limit,
so a decompression bomb or a forged multi-gigabyte length field fails fast with
:class:`~modelsentry.models.errors.LimitExceededError` instead of exhausting memory.
:class:`ChecksumReader` computes a checksum on the way, and :class:`ZlibReader` adds
streaming zlib decompression, which the standard library only offers for gzip.
"""

import lzma
import tarfile
import zipfile
import zlib
from typing import Protocol

from modelsentry.models.errors import LimitExceededError, StreamReadError

# Errors decompressors and archive readers raise for corrupt data (checked against
# CPython 3.12 gzip, bz2, lzma, zlib, zipfile and tarfile).
_CORRUPT_STREAM_ERRORS = (
    OSError,
    EOFError,
    zlib.error,
    lzma.LZMAError,
    zipfile.BadZipFile,
    tarfile.TarError,
)

_CHUNK = 64 * 1024


class BinarySource(Protocol):
    """The subset of a binary file object the readers need."""

    def read(self, size: int = -1, /) -> bytes:
        """Read up to ``size`` bytes."""
        ...


class BoundedReader:
    r"""Read from ``source`` without ever returning more than ``limit`` bytes in total.

    Errors the source raises for corrupt data (for example decompression) are re-raised
    as :class:`~modelsentry.models.errors.StreamReadError`.

    Args:
        source: Underlying binary stream.
        limit: Maximum number of bytes that may be consumed.
        what: Description used in error messages, ending in ``" size"``.
        record: Keep a copy of the first ``record`` bytes read, for
            :meth:`recorded`.

    Example:
        >>> import io
        >>> reader = BoundedReader(io.BytesIO(b"ab\ncd"), limit=10, what="test")
        >>> reader.readline(), reader.tell(), reader.read(5), reader.peek(1)
        (b'ab\n', 3, b'cd', b'')
    """

    def __init__(self, source: BinarySource, limit: int, what: str, *, record: int = 0) -> None:
        """Wrap ``source``."""
        self._source = source
        self._limit = limit
        self._record = record
        self._recorded = bytearray()
        self._what = what
        self._position = 0
        self._pushback = b""

    def tell(self) -> int:
        """Number of bytes consumed so far (the offset of the next byte)."""
        return self._position

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes (all remaining bytes when negative)."""
        wanted = self._limit + 1 - self._position if size < 0 else size
        data = self._take(wanted)
        self._position += len(data)
        if self._position > self._limit:
            msg = f"{self._what} limit of {self._limit} bytes reached"
            raise LimitExceededError(msg)
        if len(self._recorded) < self._record:
            self._recorded += data[: self._record - len(self._recorded)]
        return data

    def recorded(self) -> bytes:
        r"""Return the first ``record`` bytes of the stream, reading on if necessary.

        Analyzers may stop early (a pickle ends at ``STOP``), so the rest of the window
        is read here. A read error or limit in that remainder ends the window: errors
        the analyzer itself ran into have already been reported by it.

        Example:
            >>> import io
            >>> reader = BoundedReader(io.BytesIO(b"abcdef"), 10, "test size", record=4)
            >>> reader.read(2), reader.recorded()
            (b'ab', b'abcd')
        """
        while len(self._recorded) < self._record:
            try:
                chunk = self.read(min(_CHUNK, self._record - len(self._recorded)))
            except (StreamReadError, LimitExceededError):
                break
            if not chunk:
                break
        return bytes(self._recorded)

    def readline(self, size: int = -1) -> bytes:
        r"""Read one line including its ``\n`` (bounded by ``size`` and the limit)."""
        line = bytearray()
        while size < 0 or len(line) < size:
            byte = self.read(1)
            line += byte
            if byte in {b"", b"\n"}:
                break
        return bytes(line)

    def peek(self, size: int) -> bytes:
        """Return up to ``size`` upcoming bytes without consuming them."""
        missing = size - len(self._pushback)
        if missing > 0:
            self._pushback += self._source_read(missing)
        return self._pushback[:size]

    def _take(self, size: int) -> bytes:
        head, self._pushback = self._pushback[:size], self._pushback[size:]
        if len(head) < size:
            head += self._source_read(min(size - len(head), self._limit + 1))
        return head

    def _source_read(self, size: int) -> bytes:
        try:
            return self._source.read(size)
        except _CORRUPT_STREAM_ERRORS as exc:
            msg = f"corrupt {self._what.removesuffix(' size')}: {exc}"
            raise StreamReadError(msg) from exc


class ChecksumReader:
    """Pass reads through and keep the CRC-32 and the size of what was read.

    Args:
        source: Underlying binary stream.

    Example:
        >>> import io, zlib
        >>> reader = ChecksumReader(io.BytesIO(b"hello"))
        >>> reader.read(), reader.size, reader.crc == zlib.crc32(b"hello")
        (b'hello', 5, True)
    """

    def __init__(self, source: BinarySource) -> None:
        """Wrap ``source``."""
        self._source = source
        self.crc = 0
        self.size = 0

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes (all remaining bytes when negative)."""
        data = self._source.read(size)
        self.crc = zlib.crc32(data, self.crc)
        self.size += len(data)
        return data


class ZlibReader:
    """Streaming zlib decompressor exposing ``read(n)``.

    Args:
        source: Compressed binary stream.

    Raises:
        zlib.error: From :meth:`read` if the compressed data is corrupt.

    Example:
        >>> import io, zlib
        >>> ZlibReader(io.BytesIO(zlib.compress(b"hello"))).read(5)
        b'hello'
    """

    def __init__(self, source: BinarySource) -> None:
        """Wrap ``source``."""
        self._source = source
        self._inflater = zlib.decompressobj()
        self._buffer = b""

    def read(self, size: int = -1) -> bytes:
        """Return up to ``size`` decompressed bytes (all remaining when negative)."""
        while (size < 0 or len(self._buffer) < size) and not self._inflater.eof:
            pending = self._inflater.unconsumed_tail or self._source.read(_CHUNK)
            if not pending:
                break
            room = _CHUNK if size < 0 else max(size - len(self._buffer), 1)
            self._buffer += self._inflater.decompress(pending, room)
        if size < 0:
            data, self._buffer = self._buffer, b""
            return data
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data
