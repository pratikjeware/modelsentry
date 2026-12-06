"""Tests for format sniffing, bounded readers and the finding model."""

import bz2
import gzip
import io
import lzma
import struct
import zlib

import pytest

from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.models.errors import LimitExceededError, StreamReadError
from modelsentry.models.sniff import Kind, sniff
from modelsentry.models.streams import BoundedReader, ZlibReader


def _tar_header() -> bytes:
    return bytes(257) + b"ustar\x0000" + bytes(250)


@pytest.mark.parametrize(
    ("header", "kind"),
    [
        (b"PK\x03\x04....", Kind.ZIP),
        (b"PK\x05\x06", Kind.ZIP),
        (b"\x80\x02}q\x00.", Kind.PICKLE),
        (b"\x80\x05\x95", Kind.PICKLE),
        (b"\x80\x01", Kind.UNKNOWN),  # protocol 1 has no PROTO opcode
        (b"\x80", Kind.UNKNOWN),
        (b"\x89HDF\r\n\x1a\n", Kind.HDF5),
        (b"GGUF\x03\x00", Kind.GGUF),
        (b"\x93NUMPY\x01\x00", Kind.NUMPY),
        (gzip.compress(b"x"), Kind.GZIP),
        (zlib.compress(b"x"), Kind.ZLIB),
        (bz2.compress(b"x"), Kind.BZ2),
        (lzma.compress(b"x"), Kind.XZ),
        (b"\x04\x22\x4d\x18", Kind.LZ4),
        (_tar_header(), Kind.TAR),
        (struct.pack("<Q", 20) + b'{"a":', Kind.SAFETENSORS),
        (struct.pack("<Q", 1) + b"{", Kind.UNKNOWN),  # implausibly small header
        (struct.pack("<Q", 20) + b"[", Kind.UNKNOWN),
        (b"x", Kind.UNKNOWN),
        (b"", Kind.UNKNOWN),
        (b"(dp0\n", Kind.UNKNOWN),  # protocol 0 pickle
        (b"\x78\x00", Kind.UNKNOWN),  # zlib method byte, bad checksum
        (b"\x89\x9c", Kind.UNKNOWN),  # window too large
    ],
)
def test_sniff(header: bytes, kind: Kind) -> None:
    assert sniff(header) is kind


def test_bounded_reader_enforces_limit() -> None:
    reader = BoundedReader(io.BytesIO(b"abcdef"), limit=3, what="unit size")
    assert reader.read(3) == b"abc"
    with pytest.raises(LimitExceededError, match="unit size limit of 3 bytes"):
        reader.read(1)


def test_bounded_reader_read_all_and_huge_sizes() -> None:
    reader = BoundedReader(io.BytesIO(b"abc"), limit=10, what="unit size")
    assert reader.read(2**62) == b"abc"
    assert BoundedReader(io.BytesIO(b"abc"), limit=10, what="unit size").read() == b"abc"
    with pytest.raises(LimitExceededError):
        BoundedReader(io.BytesIO(b"abcd"), limit=3, what="unit size").read()


def test_bounded_reader_readline_and_peek() -> None:
    reader = BoundedReader(io.BytesIO(b"ab\ncdef"), limit=100, what="unit size")
    assert reader.peek(4) == b"ab\nc"
    assert reader.peek(2) == b"ab"
    assert reader.readline() == b"ab\n"
    assert reader.readline(2) == b"cd"
    assert reader.tell() == 5
    assert reader.readline() == b"ef"
    assert reader.readline() == b""


def test_bounded_reader_wraps_corrupt_stream_errors() -> None:
    corrupt = gzip.GzipFile(fileobj=io.BytesIO(b"\x1f\x8bnot gzip"), mode="rb")
    reader = BoundedReader(corrupt, limit=100, what="decompressed gzip size")
    with pytest.raises(StreamReadError, match="corrupt decompressed gzip"):
        reader.read(10)
    fresh = gzip.GzipFile(fileobj=io.BytesIO(b"\x1f\x8bnot gzip"), mode="rb")
    with pytest.raises(StreamReadError, match="corrupt x:"):
        BoundedReader(fresh, limit=100, what="x size").peek(1)


def test_zlib_reader_streams_and_detects_corruption() -> None:
    data = bytes(range(256)) * 1000
    reader = ZlibReader(io.BytesIO(zlib.compress(data)))
    chunks = []
    while chunk := reader.read(1000):
        chunks.append(chunk)
    assert b"".join(chunks) == data
    assert ZlibReader(io.BytesIO(zlib.compress(data))).read() == data
    assert ZlibReader(io.BytesIO(b"")).read(5) == b""
    with pytest.raises(zlib.error):
        ZlibReader(io.BytesIO(b"\x78\x9cgarbage")).read(5)


def test_severity_ordering_is_by_rank() -> None:
    assert sorted([Severity.CRITICAL, Severity.INFO, Severity.MEDIUM]) == [
        Severity.INFO,
        Severity.MEDIUM,
        Severity.CRITICAL,
    ]
    assert Severity.LOW <= Severity.LOW
    assert Severity.HIGH >= Severity.MEDIUM
    assert not Severity.INFO > Severity.LOW
    assert Severity.CRITICAL.rank == 4
    assert Severity.HIGH.__lt__("high") is NotImplemented
    assert Severity.HIGH.__le__("high") is NotImplemented
    assert Severity.HIGH.__gt__("high") is NotImplemented
    assert Severity.HIGH.__ge__("high") is NotImplemented


def test_location_and_scan_result() -> None:
    assert str(Location("a.pt")) == "a.pt"
    assert str(Location("a.pt", None, 0)) == "a.pt@0"
    low = Finding("X-1", Severity.LOW, "m", Location("a"))
    high = Finding("X-2", Severity.HIGH, "m", Location("a"))
    result = ScanResult("a", "pickle", (low, high))
    assert result.max_severity is Severity.HIGH
    assert result.at_or_above(Severity.MEDIUM) == (high,)
    assert ScanResult("a", "pickle", ()).max_severity is None
