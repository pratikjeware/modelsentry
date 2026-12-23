"""Tests for the Keras configuration and HDF5 analyzer. No model is ever built."""

import io
import json
from pathlib import Path

import h5py
import numpy as np
import pytest

from modelsentry.corpus.keras import legacy_h5_model
from modelsentry.findings import Finding, Severity
from modelsentry.models import keras_scan
from modelsentry.models.keras_policy import keras_policy
from modelsentry.models.keras_scan import scan_hdf5, scan_keras_config
from modelsentry.models.limits import ScanLimits
from tests.scan_helpers import context, rule_ids


def scan(config: object) -> list[Finding]:
    return list(scan_keras_config(json.dumps(config), context()).findings)


def keras3(
    class_name: str, module: str | None = "keras.layers", **config: object
) -> dict[str, object]:
    return {"module": module, "class_name": class_name, "config": config, "registered_name": None}


def function(module: str, name: str) -> dict[str, object]:
    return {"module": module, "class_name": "function", "config": name, "registered_name": name}


def legacy(class_name: str, **config: object) -> dict[str, object]:
    return {"class_name": class_name, "config": config}


CODE = ["YWJj", None, None]


@pytest.mark.parametrize(
    "config",
    [
        keras3("Lambda", function={"class_name": "__lambda__", "config": {"code": "YWJj"}}),
        {"anything": [{"class_name": "__lambda__", "config": {"value": "YWJj"}}]},
        legacy("Lambda", function=CODE, function_type="lambda"),
        legacy("Lambda", function=CODE),
        legacy("Lambda", function="f", output_shape=CODE, output_shape_type="lambda"),
        legacy("Lambda", function="f", mask=CODE),
        legacy(
            "Sequential", layers=[legacy("TimeDistributed", layer=legacy("Lambda", function=CODE))]
        ),
        {**keras3("TorchModuleWrapper"), "config": {"module": "YWJj"}},
    ],
)
def test_serialized_code(config: object) -> None:
    findings = scan(config)
    assert "MS-KER-001" in rule_ids(findings)
    assert max(f.severity for f in findings) is Severity.HIGH


@pytest.mark.parametrize(
    ("config", "severity", "name"),
    [
        (function("os", "system"), Severity.CRITICAL, "os.system"),
        (function("builtins", "exec"), Severity.CRITICAL, "builtins.exec"),
        (keras3("Popen", "subprocess"), Severity.CRITICAL, "subprocess.Popen"),
        (function("keras.utils", "get_file"), Severity.HIGH, "keras.utils.get_file"),
        (function("keras.src.utils.file_utils", "get_file"), Severity.HIGH, "get_file"),
        (legacy("TFOpLambda", function="io.read_file"), Severity.HIGH, "io.read_file"),
        ({"x": {"y": [function("os", "system")]}}, Severity.CRITICAL, "os.system"),
    ],
)
def test_dangerous_callables(config: object, severity: Severity, name: str) -> None:
    (finding,) = scan(config)
    assert (finding.rule_id, finding.severity) == ("MS-KER-002", severity)
    assert name in finding.message


@pytest.mark.parametrize(
    ("config", "name"),
    [
        (keras3("Capsule", "mylib.layers"), "class mylib.layers.Capsule"),
        (keras3("Thing", None), "class Thing"),
        ({**keras3("Thing", None), "registered_name": "pkg>Thing"}, "class pkg>Thing"),
        (function("mylib", "swish2"), "function mylib.swish2"),
        (keras3("Thing", "builtins"), "class builtins.Thing"),
        (legacy("CapsuleLayer"), "class CapsuleLayer"),
        (legacy("Lambda", function="scale", function_type="function"), "function scale"),
        (
            {"class_name": "__typespec__", "spec_name": "S", "module": "x", "config": []},
            "class x.__typespec__",
        ),
    ],
)
def test_custom_objects(config: object, name: str) -> None:
    (finding,) = scan(config)
    assert (finding.rule_id, finding.severity) == ("MS-KER-003", Severity.MEDIUM)
    assert name in finding.message


@pytest.mark.parametrize(
    "config",
    [
        keras3("StringLookup", vocabulary="/etc/passwd"),
        keras3("TextVectorization", vocabulary="http://127.0.0.1:9/x"),
        keras3("TFSMLayer", filepath="../saved_model"),
    ],
)
def test_external_files(config: object) -> None:
    (finding,) = scan(config)
    assert (finding.rule_id, finding.severity) == ("MS-KER-004", Severity.HIGH)


@pytest.mark.parametrize(
    "config",
    [
        keras3("StringLookup", vocabulary=["a", "b"]),
        keras3("Dense", activation=function("builtins", "relu")),
        keras3("Model", "keras_hub.models"),
        {"class_name": "__tensor__", "config": {"value": 1, "dtype": "int32"}},
        legacy("Dense", kernel_initializer=legacy("GlorotUniform", seed=None)),
        legacy("TFOpLambda", function="math.add"),
        {"class_name": 5},
        [],
    ],
)
def test_ordinary_configurations(config: object) -> None:
    assert scan(config) == []


def test_repeated_objects_are_reported_once() -> None:
    assert len(scan([legacy("Capsule")] * 5)) == 1


@pytest.mark.parametrize("raw", ["{", "[" * 200_000, b"\xff\x00"])
def test_malformed_json(raw: str | bytes) -> None:
    report = scan_keras_config(raw, context())
    assert report.objects == 0
    assert rule_ids(list(report.findings)) == ["MS-FMT-003"]


def test_policy_lists_are_loaded() -> None:
    policy = keras_policy()
    assert {"Dense", "Functional", "CuDNNLSTM"} <= policy.builtin_classes
    assert "get_file" in policy.non_modeling_functions


def hdf5(build: object) -> bytes:
    buffer = io.BytesIO()
    assert callable(build)
    with h5py.File(buffer, "w") as handle:
        build(handle)
    return buffer.getvalue()


def test_legacy_model() -> None:
    is_model, findings = scan_hdf5(io.BytesIO(legacy_h5_model((4,), with_lambda=True)), context())
    assert is_model
    assert rule_ids(findings) == ["MS-KER-001"]
    assert findings[0].location.member == "model_config"


def test_training_config_is_analysed() -> None:
    config = json.dumps({"loss": legacy("MyLoss")})
    data = hdf5(lambda f: f.attrs.__setitem__("training_config", config))
    assert rule_ids(scan_hdf5(io.BytesIO(data), context())[1]) == ["MS-KER-003"]


def test_configuration_attribute_problems(monkeypatch: pytest.MonkeyPatch) -> None:
    data = hdf5(lambda f: f.attrs.__setitem__("model_config", 5))
    assert "attribute is" in scan_hdf5(io.BytesIO(data), context())[1][0].message
    monkeypatch.setattr(keras_scan, "MAX_CONFIG_BYTES", 10)
    model = legacy_h5_model((4,), with_lambda=False)
    assert rule_ids(scan_hdf5(io.BytesIO(model), context())[1]) == ["MS-SCAN-001"]


def _virtual(handle: h5py.File) -> None:
    layout = h5py.VirtualLayout(shape=(4,), dtype="u1")
    layout[:] = h5py.VirtualSource("other.h5", "secret", shape=(4,))
    handle.create_virtual_dataset("v", layout)
    local = h5py.VirtualLayout(shape=(4,), dtype="u1")
    local[:] = h5py.VirtualSource(".", "data", shape=(4,))
    handle.create_virtual_dataset("same_file", local)


def _external(handle: h5py.File) -> None:
    handle.create_dataset("g/x", (4,), "u1", external=[("/etc/hostname", 0, 4)])


def _link(handle: h5py.File) -> None:
    handle["l"] = h5py.ExternalLink("other.h5", "/")


@pytest.mark.parametrize(
    ("build", "path", "file"),
    [(_virtual, "/v", "other.h5"), (_external, "/g/x", "/etc/hostname"), (_link, "/l", "other.h5")],
)
def test_hdf5_external_references(build: object, path: str, file: str) -> None:
    is_model, findings = scan_hdf5(io.BytesIO(hdf5(build)), context())
    assert not is_model
    (finding,) = findings
    assert finding.rule_id == "MS-KER-004"
    assert finding.evidence == {"object": path, "file": file}


def _cyclic(handle: h5py.File) -> None:
    group = handle.create_group("a")
    group["back"] = handle["/"]
    group["soft"] = h5py.SoftLink("/nowhere")
    group.create_dataset("w", data=np.zeros(3))
    handle["type"] = np.dtype("f8")


def test_hdf5_cycles_and_soft_links_are_harmless() -> None:
    assert scan_hdf5(io.BytesIO(hdf5(_cyclic)), context()) == (False, [])


def test_hdf5_object_limit_and_corruption(tmp_path: Path) -> None:
    data = hdf5(_cyclic)
    assert rule_ids(scan_hdf5(io.BytesIO(b""), context())[1]) == ["MS-FMT-003"]
    limited = scan_hdf5(io.BytesIO(data), context(limits=ScanLimits(max_members=2)))
    assert rule_ids(limited[1]) == ["MS-SCAN-001"]
    broken = scan_hdf5(io.BytesIO(data[:100]), context())
    assert rule_ids(broken[1]) == ["MS-FMT-003"]
