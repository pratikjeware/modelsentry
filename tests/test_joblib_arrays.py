"""joblib writes NumPy array data inside the pickle stream; the analyzer must step over it.

Layout per joblib 1.5 ``numpy_pickle.py``: ``NumpyArrayWrapper`` is created with
``NEWOBJ``, its state dict (``shape``, ``dtype``, ``order``, optional
``numpy_array_alignment_bytes``) is applied with ``BUILD``, and ``joblib.load`` then
reads the raw array bytes (after a padding-length byte and padding when alignment is
set) or, for object arrays, a nested pickle, straight from the file.
"""

import struct

from modelsentry.findings import Severity
from modelsentry.models.limits import ScanLimits
from tests.scan_helpers import findings_of, globals_of, rule_ids

OS_SYSTEM_P2 = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."


def _str(text: str) -> bytes:
    data = text.encode()
    return b"\x8c" + bytes([len(data)]) + data


def _int(value: int) -> bytes:
    return b"K" + bytes([value]) if 0 <= value < 256 else b"J" + struct.pack("<i", value)


def _wrapper(dtype: str, shape: tuple[int, ...], *, aligned: bool = False) -> bytes:
    """Opcodes that build and BUILD a NumpyArrayWrapper (no trailing data)."""
    dims = b"(" + b"".join(_int(d) for d in shape) + b"t"
    dtype_obj = _str("numpy") + _str("dtype") + b"\x93" + _str(dtype) + b"\x89\x88\x87R"
    dtype_obj += b"(" + _int(3) + _str("<") + b"NNN" + _int(-1) + _int(-1) + _int(0) + b"tb"
    state = b"}(" + _str("subclass") + _str("numpy") + _str("ndarray") + b"\x93"
    state += _str("shape") + dims + _str("order") + _str("C") + _str("dtype") + dtype_obj
    if aligned:
        state += _str("numpy_array_alignment_bytes") + _int(16)
    state += b"u"
    return _str("joblib.numpy_pickle") + _str("NumpyArrayWrapper") + b"\x93)\x81" + state + b"b"


def _joblib(*parts: bytes) -> bytes:
    """A protocol-4 list whose items are the given opcode/data parts."""
    return b"\x80\x04](" + b"".join(parts) + b"e."


def test_raw_array_data_is_skipped() -> None:
    data = _joblib(_wrapper("f8", (2, 3)), bytes(48), _str("after"))
    assert findings_of(data) == []


def test_payload_after_array_data_is_found() -> None:
    raw = b"\x80" * 40  # array bytes that look like opcodes must not be parsed
    data = _joblib(_wrapper("i4", (10,)), raw, b"cos\nsystem\n" + _str("x") + b"\x85R")
    findings = findings_of(data)
    assert globals_of(findings) == {"os.system"}
    assert findings[0].severity is Severity.CRITICAL


def test_aligned_array_padding_is_skipped() -> None:
    padding = 5
    data = _joblib(
        _wrapper("U2", (3,), aligned=True), bytes([padding]) + b"\xff" * padding, bytes(24)
    )
    assert findings_of(data) == []


def test_object_array_nested_pickle_is_analysed() -> None:
    data = _joblib(_wrapper("O8", (1,)), OS_SYSTEM_P2, _str("after"))
    findings = findings_of(data)
    assert globals_of(findings) == {"os.system"}
    member = findings[0].location.member
    assert member is not None
    assert member.startswith("joblib object array@")


def test_object_array_respects_depth_limit() -> None:
    data = _joblib(_wrapper("O8", (1,)), OS_SYSTEM_P2)
    findings = findings_of(data, limits=ScanLimits(max_depth=0))
    assert rule_ids(findings) == ["MS-SCAN-001"]


def test_incomplete_object_array_pickle() -> None:
    findings = findings_of(_joblib(_wrapper("O8", (1,)), b"\x80\x02cos\nsystem\n"))
    assert rule_ids(findings) == ["MS-PKL-001", "MS-PKL-006", "MS-PKL-006"]


def test_unsupported_dtype_and_shape_are_malformed() -> None:
    not_a_tuple = _wrapper("f8", (1,)).replace(b"(" + _int(1) + b"t", _int(1))
    for wrapper in (_wrapper("float", (1,)), not_a_tuple):
        findings = findings_of(_joblib(wrapper, bytes(8)))
        assert "cannot determine the size" in findings[-1].message
    scalar = findings_of(_joblib(_wrapper("f8", ()), bytes(8)))
    assert scalar == []
    bad_shape = _wrapper("f8", (2,)).replace(b"(" + _int(2) + b"t", b"(" + _str("x") + b"t")
    findings = findings_of(_joblib(bad_shape, bytes(16)))
    assert "shape is not a tuple of non-negative integers" in findings[-1].message


def test_dtype_built_from_unknown_values_is_malformed() -> None:
    wrapper = _wrapper("f8", (1,)).replace(_str("f8"), _int(8))
    findings = findings_of(_joblib(wrapper, bytes(8)))
    assert "cannot determine the size" in findings[-1].message


def test_dtype_that_is_not_a_numpy_dtype_is_malformed() -> None:
    wrapper = _wrapper("f8", (1,))
    start = wrapper.index(_str("dtype") + _str("numpy"))
    end = wrapper.index(b"tb", start) + 2
    replaced = wrapper[:start] + _str("dtype") + _str("f8") + wrapper[end:]
    findings = findings_of(_joblib(replaced, bytes(8)))
    assert "cannot determine the size" in findings[-1].message


def test_truncated_array_data_and_padding() -> None:
    truncated = findings_of(b"\x80\x04" + _wrapper("f8", (4,)) + bytes(8))
    assert "array data is truncated" in truncated[-1].message
    no_padding = findings_of(b"\x80\x04" + _wrapper("f8", (1,), aligned=True))
    assert "padding is truncated" in no_padding[-1].message


def test_build_on_other_objects_keeps_the_object() -> None:
    # A dict built and then BUILT with a state: the generic path must keep the stack.
    data = b"\x80\x02}q\x00}b."
    assert findings_of(data) == []


def test_dict_opcodes_track_string_keys() -> None:
    # Protocol 0 DICT and SETITEM forms, including a non-string key.
    data = b"(dp0\nS'a'\nI1\nsI2\nI3\ns(S'k'\nI4\nd."
    assert findings_of(data) == []
