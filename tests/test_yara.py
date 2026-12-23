"""Every built-in YARA rule compiles and has positive and negative samples."""

import base64
import pickle

import pytest

from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.payloads import PAYLOADS, Payload
from modelsentry.corpus.pickles import Encoding, direct_call
from modelsentry.corpus.samples import Label
from modelsentry.findings import Severity
from modelsentry.models.errors import SignatureError
from modelsentry.yara.engine import SignatureEngine, builtin_sources, compile_rules, default_engine
from tests.scan_helpers import context, rule_ids

BLOB = base64.b64encode(bytes(60))
CASES: dict[str, tuple[list[bytes], list[bytes]]] = {
    "Pickle_Command_Execution": (
        [
            b"cos\nsystem\n",
            b"(S'x'\niposix\nsystem\n",
            b"\x80\x02csubprocess\nPopen\n",
            b"cpty\nspawn\n",
            b"\x8c\x02os\x94\x8c\x06system\x94\x93",
            b"\x8c\x02nt\x8c\x05popen\x93",
            b"\x8c\nsubprocess\x94\x8c\x04call\x94\x93",
            b"\x8c\x03pty\x94\x8c\x05spawn\x94\x93",
        ],
        [
            pickle.dumps({"os": "system", "subprocess": "Popen"}, protocol=4),
            pickle.dumps(["os\nsystem", "posix"], protocol=0),
            b"import os\nos.system('ls')\n",
            b"ctorch\nFloatStorage\n",
        ],
    ),
    "Pickle_Dynamic_Code": (
        [b"c__builtin__\neval\n", b"\x8c\x08builtins\x94\x8c\x04exec\x94\x93"],
        [b"cbuiltins\nset\n", pickle.dumps(["builtins", "eval"], protocol=4)],
    ),
    "GGUF_Template_Python_Internals": (
        [b"GGUF tokenizer.chat_template {{ x.__class__ }}"],
        [
            b"GGUF tokenizer.chat_template {{ message.role }} __class__",
            b"GGUF tokens __class__ {{ x }}",
            b"tokenizer.chat_template {{ x.__class__ }}",
        ],
    ),
    "Keras_Lambda_Bytecode": (
        [b'{"class_name": "__lambda__"}', b'"function_type":"lambda"'],
        [b'{"class_name": "Lambda"}', b'"function_type": "function"'],
    ),
    "Embedded_Reverse_Shell": (
        [
            b"cat </dev/tcp/127.0.0.1/9",
            b"nc -n -e /bin/sh 127.0.0.1 9",
            b"os.dup2(s.fileno(), 0)",
        ],
        [b"/dev/tcp", b"nc -l 9", b"sync -e /bin/sh", b"os.dup2", b"bash nc /bin/sh"],
    ),
    "Embedded_Download_And_Execute": (
        [
            b"curl -s http://127.0.0.1:9/x | sh",
            b"wget -qO- https://127.0.0.1:9/x|sudo bash",
            b"PowerShell -nop -enc " + BLOB,
        ],
        [b"curl http://127.0.0.1:9/x -o y", b"curl | sh", b"powershell -File a.ps1"],
    ),
}


def matches(data: bytes) -> set[str]:
    return {f.evidence["signature"] for f in default_engine().scan(data, context())}


def test_every_rule_has_cases() -> None:
    assert {rule.identifier for rule in default_engine().rules} == set(CASES)
    assert set(builtin_sources()) == {
        "embedded_shell",
        "gguf_template_ssti",
        "keras_code",
        "pickle_malicious",
    }


@pytest.mark.parametrize("name", CASES)
def test_positive_and_negative_samples(name: str) -> None:
    positive, negative = CASES[name]
    for data in positive:
        assert name in matches(data), data
    for data in negative:
        assert name not in matches(data), data


@pytest.mark.parametrize("payload", PAYLOADS, ids=lambda p: p.slug)
def test_pickle_rules_cover_both_import_encodings(payload: Payload) -> None:
    for encoding in (Encoding.GLOBAL_P2, Encoding.STACK_GLOBAL_P4):
        hit = matches(direct_call(payload, encoding))
        assert bool(hit) == (payload.module != "webbrowser")


def test_no_rule_matches_a_benign_sample() -> None:
    for sample in all_samples():
        if sample.label is Label.BENIGN:
            assert matches(sample.build()) == set(), sample.sample_id


def test_finding_details() -> None:
    (finding,) = default_engine().scan(b"xx cos\nsystem\n", context())
    assert (finding.rule_id, finding.severity) == ("MS-YAR-001", Severity.CRITICAL)
    assert finding.location.offset == 3
    assert finding.evidence == {"signature": "Pickle_Command_Execution", "string": "$global"}


def test_rule_without_strings_has_no_offset() -> None:
    engine = compile_rules(
        {"t": 'rule T { meta: severity = "low" description = "d" condition: filesize > 1 }'}
    )
    (finding,) = engine.scan(b"abc", context())
    assert (finding.location.offset, finding.severity) == (None, Severity.LOW)


@pytest.mark.parametrize(
    ("source", "text"),
    [
        ("rule T { condition: ", "do not compile"),
        ('include "other.yar"', "do not compile"),
        ("rule T { condition: true }", "needs a description"),
        ('rule T { meta: description = "d" severity = "bad" condition: true }', "valid severity"),
    ],
)
def test_invalid_rules_are_rejected(source: str, text: str) -> None:
    with pytest.raises(SignatureError, match=text):
        compile_rules({"t": source})


def test_timeout_fails_closed() -> None:
    loop = "for any i in (1..100000000) : (for any j in (1..100000000) : (i * j == 0))"
    slow = f'rule T {{ meta: severity = "low" description = "d" condition: {loop} }}'
    engine = SignatureEngine(compile_rules({"t": slow}).rules, timeout=1)
    findings = engine.scan(b"a", context())
    assert rule_ids(findings) == ["MS-SCAN-001"]
