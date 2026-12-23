"""Tests for the GGUF metadata reader."""

import io
import struct

import pytest

from modelsentry.corpus.gguf import gguf_file
from modelsentry.corpus.templates import CHATML, SSTI_TEMPLATES
from modelsentry.findings import Finding
from modelsentry.models.gguf_scan import scan_gguf
from modelsentry.models.limits import ScanLimits
from modelsentry.models.streams import BoundedReader
from tests.scan_helpers import context, rule_ids

GADGET = SSTI_TEMPLATES["cycler-globals"]
KEY = "tokenizer.chat_template"


def scan(data: bytes, limits: ScanLimits | None = None) -> list[Finding]:
    ctx = context(limits=limits)
    reader = BoundedReader(io.BytesIO(data), ctx.limits.max_stream_bytes, "file size")
    return scan_gguf(reader, ctx)


def raw_gguf(pairs: list[tuple[str, int, bytes]], order: str = "<", version: int = 3) -> bytes:
    out = b"GGUF" + struct.pack(f"{order}IQQ", version, 0, len(pairs))
    for key, value_type, value in pairs:
        out += struct.pack(f"{order}Q", len(key)) + key.encode()
        out += struct.pack(f"{order}I", value_type) + value
    return out


def string(text: str, order: str = "<") -> bytes:
    return struct.pack(f"{order}Q", len(text)) + text.encode()


def test_template_location_points_at_the_template() -> None:
    data = gguf_file({"general.name": "m", KEY: GADGET})
    finding = scan(data)[0]
    assert finding.rule_id == "MS-TPL-001"
    assert finding.location.member == KEY
    assert finding.location.offset == data.index(GADGET.encode())


def test_every_value_type_is_skipped_correctly() -> None:
    sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
    pairs = [(f"scalar.{t}", t, bytes(size)) for t, size in sizes.items()]
    pairs += [
        ("text", 8, string("value")),
        ("ints", 9, struct.pack("<IQ", 4, 3) + bytes(12)),
        ("words", 9, struct.pack("<IQ", 8, 2) + string("a") + string("b")),
        ("nested", 9, struct.pack("<IQ", 9, 1) + struct.pack("<IQ", 0, 2) + bytes(2)),
        (KEY, 8, string(GADGET)),
    ]
    assert "MS-TPL-001" in rule_ids(scan(raw_gguf(pairs)))


def test_duplicate_and_named_templates_are_all_analysed() -> None:
    pairs = [(KEY, 8, string(GADGET)), (KEY, 8, string(CHATML)), (f"{KEY}.rag", 8, string(GADGET))]
    members = {f.location.member for f in scan(raw_gguf(pairs)) if f.rule_id == "MS-TPL-001"}
    assert members == {KEY, f"{KEY}.rag"}


def test_similar_keys_are_not_templates() -> None:
    pairs = [("tokenizer.chat_templates", 9, struct.pack("<IQ", 8, 1) + string(GADGET))]
    assert scan(raw_gguf(pairs)) == []


def test_big_endian_and_version_2() -> None:
    big = raw_gguf([(KEY, 8, string(GADGET, ">"))], order=">")
    assert "MS-TPL-001" in rule_ids(scan(big))
    assert "MS-TPL-001" in rule_ids(scan(raw_gguf([(KEY, 8, string(GADGET))], version=2)))


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (b"GGML", "missing GGUF magic"),
        (b"GGUF\x03\x00", "truncated metadata"),
        (raw_gguf([], version=1), "unsupported GGUF version 1"),
        (raw_gguf([("k", 99, b"")]), "unknown value type 99"),
        (raw_gguf([("k", 8, struct.pack("<Q", 2**62))]), "truncated metadata"),
        (raw_gguf([("k", 9, struct.pack("<IQ", 4, 2**62))]), "truncated metadata"),
        (b"GGUF" + struct.pack("<IQQ", 3, 0, 2**63), "truncated metadata"),
    ],
)
def test_malformed_metadata(data: bytes, text: str) -> None:
    (finding,) = scan(data)
    assert finding.rule_id == "MS-FMT-003"
    assert text in finding.message


@pytest.mark.parametrize(
    ("data", "limits", "text"),
    [
        (b"GGUF" + struct.pack("<IQQQ", 3, 0, 1, 70_000), {}, "key of 70000 bytes"),
        (raw_gguf([(KEY, 8, struct.pack("<Q", 2**21))]), {}, "chat template of 2097152 bytes"),
        (raw_gguf([("k", 9, struct.pack("<IQ", 9, 1) * 9)]), {}, "nesting limit of 8"),
        (raw_gguf([("a", 0, b"1"), ("b", 0, b"1")]), {"max_opcodes": 1}, "1 metadata values"),
        (gguf_file({"a": "b" * 99}), {"max_stream_bytes": 64}, "file size limit of 64 bytes"),
    ],
)
def test_limits_fail_closed(data: bytes, limits: dict[str, int], text: str) -> None:
    (finding,) = scan(data, ScanLimits(**limits))
    assert finding.rule_id == "MS-SCAN-001"
    assert text in finding.message
