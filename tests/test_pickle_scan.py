"""Tests for the opcode-level pickle analyzer (detection core)."""

import collections
import datetime
import decimal
import pickle
import uuid

import pytest

from modelsentry.corpus import pickles
from modelsentry.corpus.payloads import PAYLOADS, PAYLOADS_BY_SLUG, Payload
from modelsentry.corpus.pickle_asm import PickleAssembler
from modelsentry.findings import Finding, Severity
from modelsentry.models import pickle_scan
from modelsentry.models.limits import ScanLimits
from modelsentry.models.pickle_scan import scan_embedded_pickle
from modelsentry.models.policy import parse_document, pickle_policy
from modelsentry.models.streams import BoundedReader
from tests.scan_helpers import context, findings_of, globals_of, rule_ids, scan_bytes

OS_SYSTEM_P2 = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."


class Custom:
    """A user class: pickles of it import an unknown global."""

    def __init__(self) -> None:
        """Give instances some state to pickle."""
        self.value = 1


@pytest.mark.parametrize("payload", PAYLOADS, ids=lambda p: p.slug)
@pytest.mark.parametrize("encoding", list(pickles.Encoding))
def test_every_corpus_encoding_resolves_the_dangerous_global(
    payload: Payload, encoding: pickles.Encoding
) -> None:
    findings = findings_of(pickles.direct_call(payload, encoding))
    assert rule_ids(findings) == ["MS-PKL-001"]
    finding = findings[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence["global"] == payload.qualified_name
    assert finding.evidence["called_by"] == "REDUCE"
    assert "called by REDUCE" in finding.message


def test_memo_fed_stack_global_reports_stack_global_opcode() -> None:
    data = pickles.direct_call(PAYLOADS_BY_SLUG["os-system"], pickles.Encoding.MEMO_STACK_GLOBAL_P4)
    (finding,) = findings_of(data)
    assert finding.evidence["opcode"] == "STACK_GLOBAL"
    assert finding.location.offset is not None


def test_legacy_builtin_alias_matches_python3_name() -> None:
    (finding,) = findings_of(pickles.legacy_builtin_alias())
    assert finding.evidence["global"] == "__builtin__.exec"
    assert finding.evidence["matched"] == "builtins.exec"
    assert "matches deny entry builtins.exec" in finding.message


@pytest.mark.parametrize(
    ("module", "name"), [("builtins", "__import__"), ("importlib", "import_module")]
)
def test_getattr_import_chain_is_resolved_to_os_system(module: str, name: str) -> None:
    findings = findings_of(pickles.getattr_import_chain(module, name))
    assert globals_of(findings) == {"builtins.getattr", f"{module}.{name}", "os.system"}
    resolved = next(f for f in findings if f.evidence["global"] == "os.system")
    assert "via builtins.getattr" in resolved.message
    assert resolved.severity is Severity.CRITICAL


def test_getattr_on_an_imported_global_resolves_dotted_module() -> None:
    asm = PickleAssembler(2).global_("builtins", "getattr").mark()
    asm.global_("os", "path").str_("join").tuple_from_mark().reduce()
    findings = findings_of(asm.stop())
    assert "os.path.join" in globals_of(findings)


@pytest.mark.parametrize(
    "build",
    [
        # Attribute is not a constant string.
        lambda a: a.global_("builtins", "getattr").mark().global_("os", "path").value(1),
        # Target is neither a module nor a global.
        lambda a: a.global_("builtins", "getattr").mark().value("x").str_("y"),
        # Too few arguments.
        lambda a: a.global_("builtins", "getattr").mark().str_("y"),
        # Importer with a non-string argument.
        lambda a: a.global_("builtins", "__import__").mark().value(3),
    ],
)
def test_unresolvable_dynamic_calls_do_not_invent_globals(build: object) -> None:
    asm = PickleAssembler(2)
    assert callable(build)
    build(asm)
    findings = findings_of(asm.tuple_from_mark().reduce().stop())
    assert globals_of(findings) <= {"builtins.getattr", "builtins.__import__", "os.path"}


@pytest.mark.parametrize("module", ["pickle", "_pickle"])
def test_nested_pickle_is_scanned(module: str) -> None:
    inner = pickles.direct_call(PAYLOADS_BY_SLUG["os-system"], pickles.Encoding.GLOBAL_P2)
    findings = findings_of(pickles.nested_pickle(inner, module))
    assert globals_of(findings) == {f"{module}.loads", "os.system"}
    nested = next(f for f in findings if f.evidence["global"] == "os.system")
    assert nested.location.member is not None
    assert nested.location.member.startswith("embedded pickle@")


def test_embedded_pickle_respects_depth_limit() -> None:
    findings = scan_embedded_pickle(OS_SYSTEM_P2, context(limits=ScanLimits(max_depth=0)), 7)
    assert rule_ids(findings) == ["MS-SCAN-001"]
    assert "nesting depth" in findings[0].message


def test_nested_context_chains_member_names() -> None:
    ctx = context().nested("a").nested("b")
    assert ctx.member == "a > b"
    assert ctx.depth == 2


def test_bytes_passed_to_allowlisted_call_are_not_scanned() -> None:
    asm = PickleAssembler(3).global_("_codecs", "encode").value((OS_SYSTEM_P2,)).reduce()
    assert findings_of(asm.stop()) == []


def test_injected_state_dict_is_detected() -> None:
    findings = findings_of(pickles.injected_state_dict(PAYLOADS_BY_SLUG["os-system"]))
    assert globals_of(findings) == {"os.system"}


def test_inst_opcode_imports_and_calls() -> None:
    (finding,) = findings_of(b"(S'touch'\nios\nsystem\n.")
    assert finding.evidence == {
        "global": "os.system",
        "opcode": "INST",
        "occurrences": "1",
        "called_by": "INST",
        "matched": "os.system",
    }


@pytest.mark.parametrize(
    ("data", "called_by"),
    [
        (b"\x80\x02(cos\nsystem\nX\x01\x00\x00\x00xo.", "OBJ"),
        (b"\x80\x02cos\nsystem\n)\x81.", "NEWOBJ"),
        (b"\x80\x04cos\nsystem\n)}\x92.", "NEWOBJ_EX"),
    ],
)
def test_object_creation_opcodes_count_as_calls(data: bytes, called_by: str) -> None:
    (finding,) = findings_of(data)
    assert finding.evidence["called_by"] == called_by


def test_import_without_call_is_reported_as_not_called() -> None:
    (finding,) = findings_of(b"\x80\x02cos\nsystem\n.")
    assert finding.evidence["called_by"] == "not called"
    assert "imported, not called" in finding.message


def test_repeated_imports_are_grouped_with_count() -> None:
    asm = PickleAssembler(2).mark()
    for _ in range(3):
        asm.global_("os", "system")
    findings = findings_of(asm.tuple_from_mark().stop())
    assert len(findings) == 1
    assert findings[0].evidence["occurrences"] == "3"


def test_unknown_global_is_medium() -> None:
    (finding,) = findings_of(pickle.dumps(Custom(), protocol=2))
    assert finding.rule_id == "MS-PKL-002"
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence["global"] == f"{__name__}.Custom"
    assert "not on the allow list" in finding.message


def test_unresolved_stack_global_is_high() -> None:
    findings = findings_of(b"\x80\x04K\x01K\x02\x93.")
    assert rule_ids(findings) == ["MS-PKL-003"]
    assert findings[0].severity is Severity.HIGH


def test_dotted_name_traversal_is_reported_with_deny_match() -> None:
    data = b"\x80\x04\x8c\tposixpath\x94\x8c\tos.system\x94\x93\x94."
    findings = findings_of(data)
    assert rule_ids(findings) == ["MS-PKL-001", "MS-PKL-004"]
    assert findings[0].evidence["global"] == "posixpath.os.system"


def test_dotted_name_of_unknown_module_is_traversal_only() -> None:
    data = b"\x80\x04\x8c\x06mymodu\x8c\x0bOuter.Inner\x93."
    findings = findings_of(data)
    assert rule_ids(findings) == ["MS-PKL-002", "MS-PKL-004"]


def test_extension_opcode_is_high() -> None:
    findings = findings_of(b"\x80\x02\x82\xf0.")
    assert rule_ids(findings) == ["MS-PKL-005"]
    assert findings[0].evidence["code"] == "240"


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"\x80\x02cos\nsystem\n", "pickle exhausted"),
        (b"\x80\x02R.", "stack underflow"),
        (b"\x80\x02t.", "no MARK"),
        (b"\x80\x02h\x05.", "memo key 5"),
        (b"\x80\x02\xff.", "opcode"),
        (b"\x80\x02(o.", "OBJ without a class"),
        (b"\x80\x02q\x00.", "stack underflow"),
    ],
)
def test_malformed_streams_are_reported(data: bytes, reason: str) -> None:
    findings = findings_of(data)
    malformed = [f for f in findings if f.rule_id == "MS-PKL-006"]
    assert len(malformed) == 1
    assert reason in malformed[0].message


def test_truncated_stream_still_reports_imports_before_the_error() -> None:
    findings = findings_of(b"\x80\x02cos\nsystem\n(X\x01\x00\x00\x00xtR")
    assert rule_ids(findings) == ["MS-PKL-001", "MS-PKL-006"]


def test_opcode_limit_stops_the_scan() -> None:
    findings = findings_of(OS_SYSTEM_P2, limits=ScanLimits(max_opcodes=2))
    assert "MS-SCAN-001" in rule_ids(findings)
    assert "opcode limit" in findings[-1].message


def test_stream_byte_limit_stops_the_scan() -> None:
    findings = findings_of(OS_SYSTEM_P2, limits=ScanLimits(max_stream_bytes=4))
    assert rule_ids(findings)[-1] == "MS-SCAN-001"


def test_concatenated_pickles_are_all_scanned() -> None:
    benign = pickle.dumps({"a": 1}, protocol=2)
    findings = findings_of(benign + OS_SYSTEM_P2 + b"trailing raw storage bytes")
    assert rule_ids(findings) == ["MS-PKL-001"]


def test_stream_count_limit() -> None:
    benign = pickle.dumps(1, protocol=2)
    findings = findings_of(benign * 3, limits=ScanLimits(max_streams=2))
    assert rule_ids(findings) == ["MS-SCAN-001"]


def test_probe_rejects_non_pickles() -> None:
    assert scan_bytes(b"just some text", probe=True) is None
    assert scan_bytes(b"c<bad>\nname\n", probe=True) is None
    assert scan_bytes(b"", probe=True) is None
    # JavaScript: the "c" of "const" is the GLOBAL opcode.
    assert scan_bytes(b"const path = require('path');\nconst fs = 1;\n", probe=True) is None


def test_probe_accepts_protocol_0_pickles_and_truncated_payloads() -> None:
    assert scan_bytes(pickle.dumps({"a": [1, 2]}, protocol=0), probe=True) == []
    truncated = scan_bytes(b"cos\nsystem\n(S'x'\ntR", probe=True)
    assert truncated is not None
    assert rule_ids(truncated) == ["MS-PKL-001", "MS-PKL-006"]


BENIGN_OBJECTS: list[object] = [
    {"a": 1, "b": [1.5, None, True], "c": ("x", b"bytes")},
    collections.OrderedDict([("w", [0.0, 1.0])]),
    {1, 2, 3},
    frozenset({"a"}),
    bytearray(b"\x00\x01"),
    datetime.datetime(2026, 12, 6, 12, 0, tzinfo=datetime.UTC),
    decimal.Decimal("1.25"),
    uuid.UUID(int=7),
    collections.defaultdict(list, {"k": [1]}),
    [complex(1, 2), range(3), slice(1, 2)],
    "x" * 70_000,
    b"\x00" * 70_000,
]


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize("obj", BENIGN_OBJECTS, ids=lambda o: type(o).__name__)
def test_benign_builtin_pickles_have_no_findings(obj: object, protocol: int) -> None:
    assert findings_of(pickle.dumps(obj, protocol=protocol)) == []


def test_custom_policy_severity_is_used() -> None:
    text = "version: 1\ndeny:\n  - {module: os, names: [system], severity: high}\n"
    policy = pickle_policy(parse_document(text, "test"), "test")
    (finding,) = findings_of(OS_SYSTEM_P2, policy=policy)
    assert finding.severity is Severity.HIGH


def test_const_rejects_unexpected_argument_types() -> None:
    assert pickle_scan._const(bytearray(b"ab")) == pickle_scan._Const(b"ab")
    with pytest.raises(pickle_scan._MalformedError, match="unexpected constant"):
        pickle_scan._const(1.5)


def test_calling_a_call_result_and_repeated_calls() -> None:
    # os.system()() : the second REDUCE calls an unknown value; memo re-calls os.system.
    data = b"\x80\x02cos\nsystem\nq\x00)R)Rh\x00)R."
    (finding,) = findings_of(data)
    assert finding.evidence["called_by"] == "REDUCE"
    assert finding.evidence["occurrences"] == "1"


class _CorruptSource:
    def read(self, _size: int = -1) -> bytes:
        msg = "compressed file ended early"
        raise EOFError(msg)


def test_corrupt_data_after_a_stream_is_reported() -> None:
    reader = BoundedReader(_CorruptSource(), 100, "decompressed gzip size")
    findings: list[Finding] = []
    assert not pickle_scan._next_is_pickle(reader, context(), findings)
    assert rule_ids(findings) == ["MS-FMT-003"]
