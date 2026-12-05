"""Tests for the pickle opcode assembler."""

import io
import pickletools

import pytest

from modelsentry.corpus.errors import PickleAssemblyError
from modelsentry.corpus.pickle_asm import HIGHEST_PROTOCOL, PickleAssembler, PickleValue
from tests.unpickle_harness import record

VALUES: list[PickleValue] = [
    None,
    True,
    False,
    0,
    255,
    256,
    -1,
    2**31 - 1,
    -(2**31),
    "",
    "ascii",
    "ünïcödé",
    "x" * 300,
    [],
    ["a", 1, [2, None]],
    (),
    (1,),
    (1, 2),
    (1, 2, 3),
    (1, 2, 3, 4),
]


@pytest.mark.parametrize("protocol", range(HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize("value", VALUES, ids=repr)
def test_values_round_trip(protocol: int, value: PickleValue) -> None:
    data = PickleAssembler(protocol).value(value).stop()
    pickletools.dis(data, out=io.StringIO())  # Raises on a malformed stream.
    result, recording = record(data)
    assert result == value
    assert recording.globals == []


@pytest.mark.parametrize("protocol", [3, 4, 5])
@pytest.mark.parametrize("payload", [b"", b"\x00\x01", b"z" * 300])
def test_bytes_round_trip(protocol: int, payload: bytes) -> None:
    result, _ = record(PickleAssembler(protocol).value(payload).stop())
    assert result == payload


@pytest.mark.parametrize("protocol", [0, 1, 2])
def test_bytes_need_protocol_3(protocol: int) -> None:
    with pytest.raises(PickleAssemblyError, match="BINBYTES needs pickle protocol 3"):
        PickleAssembler(protocol).value(b"data")


@pytest.mark.parametrize("protocol", [-1, HIGHEST_PROTOCOL + 1])
def test_rejects_unknown_protocol(protocol: int) -> None:
    with pytest.raises(PickleAssemblyError, match="between 0 and 5"):
        PickleAssembler(protocol)


@pytest.mark.parametrize("number", [2**31, -(2**31) - 1])
def test_rejects_integers_outside_int32(number: int) -> None:
    with pytest.raises(PickleAssemblyError, match="32-bit"):
        PickleAssembler(2).value(number)


def test_protocol_property_and_proto_header() -> None:
    assert PickleAssembler(4).protocol == 4
    assert PickleAssembler(4).stop() == b"\x80\x04."
    assert PickleAssembler(1).stop() == b"."


def test_stack_global_unavailable_before_protocol_4() -> None:
    with pytest.raises(PickleAssemblyError, match="STACK_GLOBAL"):
        PickleAssembler(3).stack_global()


def test_binpersid_unavailable_in_protocol_0() -> None:
    with pytest.raises(PickleAssemblyError, match="BINPERSID"):
        PickleAssembler(0).binpersid()


def test_setitems_unavailable_in_protocol_0() -> None:
    with pytest.raises(PickleAssemblyError, match="SETITEMS"):
        PickleAssembler(0).setitems()


@pytest.mark.parametrize("protocol", range(HIGHEST_PROTOCOL + 1))
def test_memo_put_and_get(protocol: int) -> None:
    asm = PickleAssembler(protocol)
    slots = []
    for index in range(300):  # Exceeds one byte to cover the long-form opcodes.
        asm.value(f"s{index}")
        slots.append(asm.put())
        asm.pop()
    data = asm.mark().get(slots[0]).get(slots[299]).tuple_from_mark().stop()
    result, _ = record(data)
    assert result == ("s0", "s299")


def test_get_rejects_unknown_memo_slot() -> None:
    asm = PickleAssembler(2)
    with pytest.raises(PickleAssemblyError, match="memo index 0"):
        asm.get(0)


@pytest.mark.parametrize("protocol", range(HIGHEST_PROTOCOL + 1))
def test_empty_dict_and_setitems(protocol: int) -> None:
    asm = PickleAssembler(protocol).empty_dict()
    if protocol == 0:
        data = asm.stop()
        expected: dict[str, object] = {}
    else:
        data = asm.mark().value("k").value(1).setitems().stop()
        expected = {"k": 1}
    result, _ = record(data)
    assert result == expected


@pytest.mark.parametrize("protocol", range(HIGHEST_PROTOCOL + 1))
def test_global_and_reduce_are_recorded_not_executed(protocol: int) -> None:
    data = PickleAssembler(protocol).global_("os", "system").value(("echo",)).reduce().stop()
    _, recording = record(data)
    assert recording.globals == ["os.system"]
    assert [(call.target, call.args) for call in recording.calls] == [("os.system", ("echo",))]
