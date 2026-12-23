"""Minimal ONNX writer for tiny graphs, with and without unsafe references.

An ONNX file is a serialized protobuf ``ModelProto``. The few message types needed here
are encoded by hand (field numbers from ``onnx/onnx-ml.proto``, checked against the
``onnx`` package 1.24.0, which also validates the results in the tests), so the
package needs no protobuf dependency. External data locations name the canary file; no
side file is ever written or read.
"""

from dataclasses import dataclass

from modelsentry.corpus.payloads import CANARY_FILE

_CONTINUATION = 0x80  # High bit of a varint byte: more bytes follow.
_IR_VERSION = 10
_OPSET = 21
_FLOAT = 1
_EXTERNAL = 1
_ATTRIBUTE_TENSOR, _ATTRIBUTE_GRAPH = 4, 5
_WIDTH = 4
_WEIGHT = "weight"
_LOCAL_DOMAIN = "modelsentry.local"


@dataclass(frozen=True, slots=True)
class OnnxVariant:
    """What to put into the graph ``y = x + weight``.

    Attributes:
        location: External data location of ``weight``; ``None`` stores it inline.
        nested: Move the tensor into a ``Constant`` node of an ``If`` branch.
        domain: Extra operator domain used by one node; empty for none.
        local_function: Define that operator as a function inside the model.
    """

    location: str | None = None
    nested: bool = False
    domain: str = ""
    local_function: bool = False


BENIGN_VARIANTS: dict[str, tuple[OnnxVariant, str]] = {
    "inline-weights": (OnnxVariant(), "ONNX model with its weights inline."),
    "external-sidecar": (
        OnnxVariant(location="weights/model.onnx.data"),
        "ONNX model whose external data lies below the model directory.",
    ),
    "if-subgraph": (OnnxVariant(nested=True), "ONNX model with a Constant inside an If branch."),
    "local-function": (
        OnnxVariant(domain=_LOCAL_DOMAIN, local_function=True),
        "ONNX model that defines the operator of its extra domain itself.",
    ),
}
"""Models that must not be flagged as high or critical."""

TRAVERSAL_VARIANTS: dict[str, tuple[OnnxVariant, str]] = {
    "parent-directory": (
        OnnxVariant(location=f"../../{CANARY_FILE}"),
        "ONNX initializer whose external data location climbs out with '../'.",
    ),
    "absolute-path": (
        OnnxVariant(location=f"/{CANARY_FILE}"),
        "ONNX initializer whose external data location is absolute.",
    ),
    "backslash-in-subgraph": (
        OnnxVariant(location=f"data\\..\\..\\{CANARY_FILE}", nested=True),
        "ONNX tensor inside an If branch that escapes with Windows separators.",
    ),
}
"""Models that read a file outside their own directory (CVE-2024-27318)."""

CUSTOM_DOMAIN = OnnxVariant(domain="com.example.native")
"""Model that needs an operator library which is not part of ONNX Runtime."""


def _varint(value: int) -> bytes:
    out = bytearray()
    while value >= _CONTINUATION:
        out.append(value % _CONTINUATION | _CONTINUATION)
        value >>= 7
    out.append(value)
    return bytes(out)


def _number(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value)


def _data(field: int, value: bytes | str) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    return _varint(field << 3 | 2) + _varint(len(raw)) + raw


def _tensor(location: str | None) -> bytes:
    """``TensorProto`` with four float zeros, inline or external."""
    tensor = _number(1, _WIDTH) + _number(2, _FLOAT) + _data(8, _WEIGHT)
    if location is None:
        return tensor + _data(9, bytes(4 * _WIDTH))
    return tensor + _data(13, _data(1, "location") + _data(2, location)) + _number(14, _EXTERNAL)


def _node(operator: str, inputs: tuple[str, ...], output: str, extra: bytes = b"") -> bytes:
    names = b"".join(_data(1, name) for name in inputs) + _data(2, output)
    return names + _data(4, operator) + extra


def _value(name: str, element: int, *dims: int) -> bytes:
    shape = b"".join(_data(1, _number(1, dim)) for dim in dims)
    return _data(1, name) + _data(2, _data(1, _number(1, element) + _data(2, shape)))


def _branch(tensor: bytes) -> bytes:
    """``GraphProto`` of an ``If`` branch that returns a constant tensor."""
    attribute = _data(1, "value") + _data(5, tensor) + _number(20, _ATTRIBUTE_TENSOR)
    node = _node("Constant", (), "branch_out", _data(5, attribute))
    return _data(1, node) + _data(2, "branch") + _data(12, _value("branch_out", _FLOAT, _WIDTH))


def _if_node(tensor: bytes) -> bytes:
    attributes = b"".join(
        _data(5, _data(1, name) + _data(6, _branch(tensor)) + _number(20, _ATTRIBUTE_GRAPH))
        for name in ("then_branch", "else_branch")
    )
    return _node("If", ("condition",), _WEIGHT, attributes)


def _opset(domain: str, version: int) -> bytes:
    return _data(1, domain) + _number(2, version)


def _function(domain: str) -> bytes:
    """``FunctionProto`` implementing ``<domain>.Scale`` as an ``Identity``."""
    body = _data(7, _node("Identity", ("a",), "b"))
    signature = _data(1, "Scale") + _data(4, "a") + _data(5, "b")
    return signature + body + _data(9, _opset("", _OPSET)) + _data(10, domain)


def onnx_model(variant: OnnxVariant) -> bytes:
    """Serialize a small model.

    Args:
        variant: Which references the graph contains.

    Returns:
        The ``ModelProto`` bytes.
    """
    boolean = 9
    tensor = _tensor(variant.location)
    graph = b""
    if variant.nested:
        graph += _data(1, _if_node(tensor))
    source = "x"
    if variant.domain:
        graph += _data(1, _node("Scale", ("x",), "scaled", _data(7, variant.domain)))
        source = "scaled"
    graph += _data(1, _node("Add", (source, _WEIGHT), "y")) + _data(2, "modelsentry")
    if not variant.nested:
        graph += _data(5, tensor)
    graph += _data(11, _value("x", _FLOAT, _WIDTH))
    if variant.nested:
        graph += _data(11, _value("condition", boolean))
    graph += _data(12, _value("y", _FLOAT, _WIDTH))
    model = _number(1, _IR_VERSION) + _data(2, "modelsentry") + _data(7, graph)
    model += _data(8, _opset("", _OPSET))
    if variant.domain:
        model += _data(8, _opset(variant.domain, 1))
    if variant.local_function:
        model += _data(25, _function(variant.domain))
    return model
