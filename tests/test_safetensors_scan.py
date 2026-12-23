"""Tests for the safetensors header checks."""

import io
import json
import struct
from pathlib import Path

import pytest

from modelsentry.corpus.safetensors import (
    Malformation,
    SafeTensor,
    malformed_safetensors,
    safetensors_file,
)
from modelsentry.findings import Finding
from modelsentry.models.safetensors_scan import scan_safetensors
from modelsentry.models.scanner import Scanner
from tests.scan_helpers import context, rule_ids


def scan(data: bytes) -> list[Finding]:
    return scan_safetensors(io.BytesIO(data), len(data), context())


def pack(header: object, buffer: bytes = b"") -> bytes:
    raw = header if isinstance(header, bytes) else json.dumps(header).encode()
    return struct.pack("<Q", len(raw)) + raw + buffer


def tensor(**changes: object) -> dict[str, object]:
    return {"dtype": "F32", "shape": [1], "data_offsets": [0, 4], **changes}


def test_valid_files() -> None:
    tensors = (
        SafeTensor("a", "F16", (3,)),
        SafeTensor("e", "F32", (0,)),
        SafeTensor("b", "U8", ()),
    )
    assert scan(safetensors_file(tensors, {"format": "pt"})) == []
    assert scan(pack({})) == []
    assert scan(pack({"half": tensor(dtype="F4", shape=[2], data_offsets=[0, 1])}, b"x")) == []


@pytest.mark.parametrize(
    ("kind", "rule", "text"),
    [
        (Malformation.LENGTH_PAST_EOF, "MS-ST-001", "exceeds the file"),
        (Malformation.LENGTH_HUGE, "MS-ST-001", "exceeds the file"),
        (Malformation.OFFSETS_PAST_BUFFER, "MS-ST-001", "outside the 32-byte data buffer"),
        (Malformation.INVALID_JSON, "MS-ST-002", "invalid header"),
        (Malformation.OVERLAPPING_OFFSETS, "MS-ST-002", "overlaps"),
        (Malformation.SIZE_MISMATCH, "MS-ST-002", "does not match its shape"),
        (Malformation.BUFFER_GAP, "MS-ST-002", "belong to no tensor"),
    ],
)
def test_malformations(kind: Malformation, rule: str, text: str) -> None:
    (finding,) = scan(malformed_safetensors(kind))
    assert finding.rule_id == rule
    assert text in finding.message


@pytest.mark.parametrize(
    ("header", "text"),
    [
        (b"[1]", "not a JSON object"),
        (b"\xff\xfe{}", "invalid"),
        (b"[" * 200_000, "recursion"),
        (b'{"a": 1, "a": 2}', "duplicate JSON key"),
        ({"__metadata__": {"format": 1}}, "not a map of strings"),
        ({"__metadata__": []}, "not a map of strings"),
        ({"a": 1}, "is not an object"),
        ({"a": tensor(dtype="F33")}, "unknown dtype"),
        ({"a": tensor(shape="4")}, "invalid shape or data_offsets"),
        ({"a": tensor(shape=[-1])}, "invalid shape or data_offsets"),
        ({"a": tensor(shape=[True])}, "invalid shape or data_offsets"),
        ({"a": tensor(data_offsets=[0])}, "invalid shape or data_offsets"),
        ({"a": tensor(shape=[2**64])}, "invalid shape or data_offsets"),
        ({"a": tensor(dtype="F4", shape=[3])}, "byte boundary"),
        ({"a": tensor(data_offsets=[4, 0])}, "ends before it begins"),
        ({"a": tensor(data_offsets=[1, 4])}, "leaves a gap of 1 bytes"),
    ],
)
def test_inconsistent_headers(header: object, text: str) -> None:
    findings = scan(pack(header, bytes(4)))
    assert set(rule_ids(findings)) == {"MS-ST-002"}
    assert text in findings[0].message


def test_number_of_findings_is_bounded() -> None:
    header = {f"t{i}": tensor(data_offsets=[900 + i, 904 + i]) for i in range(100)}
    assert len(scan(pack(header))) == 20


def test_header_over_the_format_limit(tmp_path: Path) -> None:
    """A sparse file large enough to contain an over-long header."""
    path = tmp_path / "big.safetensors"
    with path.open("wb") as handle:
        handle.write(struct.pack("<Q", 100_000_001) + b'{"__metadata__"')
        handle.truncate(100_000_100)
    result = Scanner(signatures=None).scan_file(path)
    assert result.artifact_format == "safetensors"
    assert "100000000-byte limit" in result.findings[0].message
