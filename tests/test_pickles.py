"""Tests for malicious and benign raw pickle builders."""

import pickletools

import pytest

from modelsentry.corpus import pickles
from modelsentry.corpus.payloads import (
    CANARY_FILE,
    CANARY_TEXT,
    PAYLOADS,
    PAYLOADS_BY_SLUG,
    Payload,
)
from modelsentry.corpus.pickles import Encoding
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample
from tests.conftest import samples_of
from tests.unpickle_harness import SAFE_GLOBALS, Recording, record

CANARIES = (CANARY_FILE, CANARY_TEXT)


def _canary_calls(recording: Recording) -> int:
    return sum(len(recording.called_with(canary)) for canary in CANARIES)


@pytest.mark.parametrize("encoding", list(Encoding))
@pytest.mark.parametrize("payload", PAYLOADS, ids=lambda p: p.slug)
def test_direct_call_invokes_payload_with_canary(payload: Payload, encoding: Encoding) -> None:
    _, recording = record(pickles.direct_call(payload, encoding))
    assert recording.globals == [payload.qualified_name]
    assert len(recording.calls) == 1
    call = recording.calls[0]
    assert call.target == payload.qualified_name
    assert call.args == tuple(payload.args)


def test_memo_encoding_hides_strings_before_stack_global() -> None:
    data = pickles.direct_call(PAYLOADS_BY_SLUG["os-system"], Encoding.MEMO_STACK_GLOBAL_P4)
    ops = [op.name for op, _, _ in pickletools.genops(data)]
    index = ops.index("STACK_GLOBAL")
    assert ops[index - 2 : index] == ["BINGET", "BINGET"]


@pytest.mark.parametrize(
    ("encoding", "opcode"),
    [
        (Encoding.GLOBAL_P0, "GLOBAL"),
        (Encoding.GLOBAL_P2, "GLOBAL"),
        (Encoding.STACK_GLOBAL_P4, "STACK_GLOBAL"),
    ],
)
def test_encoding_uses_expected_import_opcode(encoding: Encoding, opcode: str) -> None:
    data = pickles.direct_call(PAYLOADS_BY_SLUG["builtins-exec"], encoding)
    assert opcode in {op.name for op, _, _ in pickletools.genops(data)}


def test_legacy_builtin_alias() -> None:
    _, recording = record(pickles.legacy_builtin_alias())
    assert recording.globals == ["__builtin__.exec"]
    assert recording.called_with(CANARY_TEXT)


@pytest.mark.parametrize(
    ("module", "name"), [("builtins", "__import__"), ("importlib", "import_module")]
)
def test_getattr_chain_hides_os_as_string(module: str, name: str) -> None:
    data = pickles.getattr_import_chain(module, name)
    _, recording = record(data)
    assert "os.system" not in recording.globals
    assert recording.globals == ["builtins.getattr", f"{module}.{name}"]
    targets = [call.target for call in recording.calls]
    assert targets == [f"{module}.{name}", "builtins.getattr", "builtins.getattr(...)"]
    assert recording.calls[-1].args == ("touch modelsentry_canary",)


@pytest.mark.parametrize("module", ["pickle", "_pickle"])
def test_nested_pickle_embeds_malicious_inner_stream(module: str) -> None:
    inner = pickles.direct_call(PAYLOADS_BY_SLUG["os-system"], Encoding.GLOBAL_P2)
    _, outer = record(pickles.nested_pickle(inner, module))
    assert outer.globals == [f"{module}.loads"]
    assert outer.calls[0].args == (inner,)
    _, nested = record(inner)
    assert nested.globals == ["os.system"]


def test_injected_state_dict_keeps_real_entries() -> None:
    result, recording = record(pickles.injected_state_dict(PAYLOADS_BY_SLUG["os-system"]))
    assert isinstance(result, dict)
    assert result["layer.weight"] == [0, 1, 2, 3]
    assert recording.globals == ["os.system"]
    assert recording.called_with(CANARY_FILE)


@pytest.mark.parametrize(
    "sample",
    samples_of(ArtifactFormat.PICKLE, Label.MALICIOUS),
    ids=lambda s: s.sample_id,
)
def test_every_malicious_pickle_reaches_a_canary(sample: Sample) -> None:
    data = sample.build()
    _, recording = record(data)
    if not _canary_calls(recording):
        # Nested pickles carry the canary inside the embedded stream.
        inner = recording.calls[0].args[0]
        assert isinstance(inner, bytes)
        _, recording = record(inner)
    assert _canary_calls(recording) >= 1


@pytest.mark.parametrize(
    "sample", samples_of(ArtifactFormat.PICKLE, Label.BENIGN), ids=lambda s: s.sample_id
)
def test_every_benign_pickle_round_trips_with_safe_globals_only(sample: Sample) -> None:
    key = sample.slug.rsplit("-p", 1)[0]
    result, recording = record(sample.build())
    assert result == pickles.BENIGN_OBJECTS[key]
    assert recording.calls == []
    allowed = {f"{module}.{name}" for module, name in SAFE_GLOBALS}
    assert set(recording.globals) <= allowed
