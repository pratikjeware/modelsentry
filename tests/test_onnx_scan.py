"""Tests for the ONNX walker, with the ``onnx`` package as the reference."""

import io

import onnx
import pytest
from onnx import TensorProto, helper

from modelsentry.corpus.onnx import (
    BENIGN_VARIANTS,
    CUSTOM_DOMAIN,
    TRAVERSAL_VARIANTS,
    OnnxVariant,
    onnx_model,
)
from modelsentry.corpus.samples import ArtifactFormat, Sample
from modelsentry.findings import Finding
from modelsentry.models import onnx_scan
from modelsentry.models.limits import ScanLimits
from modelsentry.models.onnx_scan import is_onnx, scan_onnx
from tests.conftest import samples_of
from tests.scan_helpers import context, rule_ids

BUDGET = 100_000


def scan(data: bytes, **limits: int) -> list[Finding]:
    return scan_onnx(io.BytesIO(data), len(data), context(limits=ScanLimits(**limits)))


def looks_like_onnx(data: bytes, budget: int = BUDGET) -> bool:
    return is_onnx(io.BytesIO(data), len(data), budget)


def external(location: str) -> TensorProto:
    tensor = TensorProto(name="w", data_type=TensorProto.FLOAT, dims=[1])
    tensor.data_location = TensorProto.EXTERNAL
    tensor.external_data.add(key="offset", value="0")
    tensor.external_data.add(key="location", value=location)
    return tensor


def model_with(graph: onnx.GraphProto) -> onnx.ModelProto:
    return helper.make_model(graph)


@pytest.mark.parametrize("sample", samples_of(ArtifactFormat.ONNX), ids=lambda s: s.sample_id)
def test_corpus_samples_are_real_onnx(sample: Sample) -> None:
    data = sample.build()
    model = onnx.load_model_from_string(data)
    assert model.graph.output[0].name == "y"
    assert looks_like_onnx(data)


@pytest.mark.parametrize(
    "variant", [BENIGN_VARIANTS[k][0] for k in ("inline-weights", "if-subgraph", "local-function")]
)
def test_self_contained_corpus_models_pass_the_onnx_checker(variant: OnnxVariant) -> None:
    onnx.checker.check_model(onnx.load_model_from_string(onnx_model(variant)))


def test_field_numbers_match_the_onnx_package() -> None:
    descriptors = {
        "MODEL": onnx.ModelProto.DESCRIPTOR,
        "GRAPH": onnx.GraphProto.DESCRIPTOR,
        "NODE": onnx.NodeProto.DESCRIPTOR,
        "ATTRIBUTE": onnx.AttributeProto.DESCRIPTOR,
        "TENSOR": onnx.TensorProto.DESCRIPTOR,
        "SPARSE_TENSOR": onnx.SparseTensorProto.DESCRIPTOR,
        "TRAINING": onnx.TrainingInfoProto.DESCRIPTOR,
        "FUNCTION": onnx.FunctionProto.DESCRIPTOR,
    }
    names = {descriptor.name: kind for kind, descriptor in descriptors.items()}
    for kind, descriptor in descriptors.items():
        expected = {
            f.number: names[f.message_type.name]
            for f in descriptor.fields
            if f.message_type is not None and f.message_type.name in names
        }
        children = onnx_scan._CHILDREN[onnx_scan._Msg[kind]]
        assert {number: child.name for number, child in children.items()} == expected


@pytest.mark.parametrize("name", TRAVERSAL_VARIANTS)
def test_corpus_traversals(name: str) -> None:
    (finding,) = scan(onnx_model(TRAVERSAL_VARIANTS[name][0]))
    assert finding.rule_id == "MS-ONNX-001"


@pytest.mark.parametrize("name", BENIGN_VARIANTS)
def test_benign_models(name: str) -> None:
    assert scan(onnx_model(BENIGN_VARIANTS[name][0])) == []


@pytest.mark.parametrize(
    ("location", "escapes"),
    [
        ("model.data", False),
        ("a/b..c/model.data", False),
        ("..", True),
        ("a/../../b", True),
        ("/etc/passwd", True),
        ("\\\\host\\share", True),
        ("C:secret", True),
        ("file:///etc/passwd", True),
        ("a\0b", True),
    ],
)
def test_locations(location: str, escapes: bool) -> None:
    findings = scan(
        model_with(onnx.GraphProto(initializer=[external(location)])).SerializeToString()
    )
    assert rule_ids(findings) == (["MS-ONNX-001"] if escapes else [])


def _node(attribute: onnx.AttributeProto) -> onnx.NodeProto:
    return onnx.NodeProto(op_type="X", attribute=[attribute])


def test_tensors_are_found_everywhere() -> None:
    bad = external("../x")
    sparse = onnx.SparseTensorProto(values=external("ok"), indices=bad)
    graph = onnx.GraphProto(initializer=[bad])
    models = [
        model_with(onnx.GraphProto(sparse_initializer=[sparse])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(t=bad))])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(tensors=[bad]))])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(g=graph))])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(graphs=[graph]))])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(sparse_tensor=sparse))])),
        model_with(onnx.GraphProto(node=[_node(onnx.AttributeProto(sparse_tensors=[sparse]))])),
    ]
    training = model_with(onnx.GraphProto())
    training.training_info.add(initialization=onnx.GraphProto(), algorithm=graph)
    function = model_with(onnx.GraphProto())
    function.functions.add(name="f", domain="d", node=[_node(onnx.AttributeProto(t=bad))])
    for model in [*models, training, function]:
        assert rule_ids(scan(model.SerializeToString())) == ["MS-ONNX-001"]


def test_custom_domains() -> None:
    (finding,) = scan(onnx_model(CUSTOM_DOMAIN))
    assert finding.rule_id == "MS-ONNX-002"
    assert finding.evidence == {"domain": "com.example.native"}
    standard = [onnx.NodeProto(op_type="X", domain=d) for d in ("ai.onnx.ml", "com.microsoft")]
    assert scan(model_with(onnx.GraphProto(node=standard)).SerializeToString()) == []
    two = [onnx.NodeProto(op_type=op, domain="d") for op in ("B", "A", "B")]
    (merged,) = scan(model_with(onnx.GraphProto(node=two)).SerializeToString())
    assert merged.message.endswith("'d': A, B")


def test_unknown_fields_and_groups_do_not_hide_a_model() -> None:
    model = onnx_model(TRAVERSAL_VARIANTS["parent-directory"][0])
    group = b"\xfb\x07" + b"\x08\x01" + b"\xfc\x07"  # Field 127: start, varint, end.
    fixed = b"\xfd\x07" + bytes(4) + b"\xf9\x07" + bytes(8)
    for data in (group + model, fixed + model):
        assert looks_like_onnx(data)
        assert rule_ids(scan(data)) == ["MS-ONNX-001"]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"plain text, not protobuf",
        b"\x08\x0a",  # Valid message without a graph.
        b"\x3a\x05ab",  # Graph longer than the file.
        b"\x3a\x02\xff\xff",  # Graph that is not a message.
        b"\x00\x01",  # Field number 0.
        b"\x3a\x00\x08" + b"\xff" * 11,  # Over-long varint.
        b"\x3a\x00\x0b",  # Group that never ends.
        b"\x3a\x00\x0c",  # Group that never started.
    ],
)
def test_other_data_is_not_onnx(data: bytes) -> None:
    assert not looks_like_onnx(data)


def test_malformed_nested_message() -> None:
    node = b"\x0a\x04\x2a\x02\xff\xff"  # node { attribute { garbage } }
    data = b"\x3a" + bytes([len(node)]) + node
    assert looks_like_onnx(data)
    assert rule_ids(scan(data)) == ["MS-FMT-003"]


def test_limits_fail_closed() -> None:
    data = onnx_model(OnnxVariant())
    assert looks_like_onnx(data, budget=3)
    assert rule_ids(scan(data, max_opcodes=3)) == ["MS-SCAN-001"]
    nested = b""
    for _ in range(60):  # graph { node { attribute { g { ... } } } }
        for tag in (b"\x32", b"\x2a", b"\x0a"):
            size = len(nested)
            nested = tag + bytes([size % 128 | 128, size // 128]) + nested
    deep = b"\x3a" + bytes([len(nested) % 128 | 128, len(nested) // 128]) + nested
    assert "nesting limit" in scan(deep)[0].message
