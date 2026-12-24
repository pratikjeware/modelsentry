"""Tests for the pickle allow/deny policy."""

from pathlib import Path

import pytest

from modelsentry.findings import Severity
from modelsentry.models.errors import PolicyError
from modelsentry.models.policy import (
    MAX_POLICY_BYTES,
    PicklePolicy,
    Verdict,
    default_policy,
    parse_document,
    pickle_policy,
    python3_spellings,
    read_policy,
)

POLICY = default_policy()


def parse_policy(text: str, source: str) -> PicklePolicy:
    return pickle_policy(parse_document(text, source), source)


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("os", "system"),
        ("posix", "system"),
        ("nt", "system"),
        ("os.path", "join"),  # submodule of a wildcard deny entry
        ("subprocess", "Popen"),
        ("commands", "getoutput"),  # Python 2 alias of subprocess
        ("builtins", "exec"),
        ("__builtin__", "eval"),
        ("builtins", "getattr"),
        ("importlib", "import_module"),
        ("importlib.util", "spec_from_file_location"),
        ("pickle", "loads"),
        ("_pickle", "loads"),
        ("socket", "socket"),
        ("webbrowser", "open"),
        ("posixpath", "os.system"),  # attribute traversal
        ("torch.storage", "_load_from_bytes"),
    ],
)
def test_dangerous_globals_are_denied(module: str, name: str) -> None:
    classification = POLICY.classify(module, name)
    assert classification.verdict is Verdict.DENY
    assert classification.severity is Severity.CRITICAL


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("collections", "OrderedDict"),
        ("torch._utils", "_rebuild_tensor_v2"),
        ("torch", "FloatStorage"),
        ("numpy.core.multiarray", "_reconstruct"),
        ("numpy._core.multiarray", "_reconstruct"),
        ("numpy.dtypes", "Float32DType"),
        ("__builtin__", "set"),  # mapped to builtins.set
        ("copy_reg", "_reconstructor"),  # mapped to copyreg
        ("_codecs", "encode"),
    ],
)
def test_framework_globals_are_allowed(module: str, name: str) -> None:
    assert POLICY.classify(module, name).verdict is Verdict.ALLOW


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("sklearn.tree", "DecisionTreeClassifier"),
        ("builtins", "type"),
        ("numpy.dtypes.sub", "X"),  # allow wildcards do not cover submodules
        ("numpy.dtypes", "A.B"),  # nor dotted names
    ],
)
def test_other_globals_are_unknown(module: str, name: str) -> None:
    classification = POLICY.classify(module, name)
    assert classification.verdict is Verdict.UNKNOWN
    assert classification.severity is None
    assert classification.matched == f"{module}.{name}"


def test_deny_wins_over_allow() -> None:
    policy = parse_policy(
        "version: 1\n"
        "deny: [{module: pkg, names: [f], severity: medium}]\n"
        "allow: [{module: pkg, names: '*'}]\n",
        "t",
    )
    assert policy.classify("pkg", "f").verdict is Verdict.DENY
    assert policy.classify("pkg", "g").verdict is Verdict.ALLOW


def test_most_severe_deny_match_wins() -> None:
    policy = parse_policy(
        "version: 1\ndeny:\n"
        "  - {module: a, names: '*', severity: medium}\n"
        "  - {module: b, names: [c], severity: critical}\n",
        "t",
    )
    result = policy.classify("a", "b.c")
    assert result.severity is Severity.CRITICAL
    assert result.matched == "b.c"


def test_python3_spellings() -> None:
    assert python3_spellings("__builtin__", "xrange") == [
        ("__builtin__", "xrange"),
        ("builtins", "range"),
    ]
    assert python3_spellings("os", "system") == [("os", "system")]


def test_empty_sections_are_allowed() -> None:
    policy = parse_policy("version: 1\n", "t")
    assert policy.classify("os", "system").verdict is Verdict.UNKNOWN


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("version: 1\ndeny: [", "invalid YAML"),
        ("- 1\n", "expected a mapping"),
        ("version: 2\n", "expected a mapping"),
        ("version: 1\nextra: 1\n", "unknown top-level keys"),
        ("version: 1\ndeny: {}\n", "'deny' must be a list"),
        ("version: 1\nallow: [1]\n", "expected keys"),
        ("version: 1\nallow: [{names: '*'}]\n", "expected keys"),
        ("version: 1\nallow: [{module: a, names: '*', severity: high}]\n", "expected keys"),
        ("version: 1\ndeny: [{module: '', names: '*'}]\n", "non-empty string"),
        ("version: 1\ndeny: [{module: a}]\n", "'names' must be"),
        ("version: 1\ndeny: [{module: a, names: []}]\n", "'names' must be"),
        ("version: 1\ndeny: [{module: a, names: [1]}]\n", "'names' must be"),
        ("version: 1\ndeny: [{module: a, names: '*', severity: low}]\n", "'severity' must be"),
    ],
)
def test_invalid_policies_are_rejected(text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        parse_policy(text, "custom.yaml")


def test_load_policy_from_file(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("version: 1\nallow: [{module: mylib, names: [Model]}]\n", encoding="utf-8")
    assert pickle_policy(read_policy(path), "t").classify("mylib", "Model").verdict is Verdict.ALLOW


def test_load_policy_errors(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read policy"):
        read_policy(tmp_path / "missing.yaml")
    big = tmp_path / "big.yaml"
    big.write_bytes(b"#" * (MAX_POLICY_BYTES + 1))
    with pytest.raises(PolicyError, match="the limit is"):
        read_policy(big)
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(PolicyError, match="cannot read policy"):
        read_policy(binary)
