"""Tests for Keras 3 and legacy HDF5 model builders."""

import base64
import io
import json
import marshal
import types
import zipfile

import h5py
import pytest

from modelsentry.corpus import keras
from modelsentry.corpus.payloads import CANARY_TEXT

LAMBDA_SOURCE = f"lambda x: (print('{CANARY_TEXT}'), x)[1]"


def _keras3_config(data: bytes) -> dict[str, object]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.namelist() == ["metadata.json", "config.json", "model.weights.h5"]
        config: dict[str, object] = json.loads(archive.read("config.json"))
        return config


def _layers(config: dict[str, object]) -> list[dict[str, object]]:
    inner = config["config"]
    assert isinstance(inner, dict)
    layers = inner["layers"]
    assert isinstance(layers, list)
    return layers


def _assert_canary_bytecode(code_b64: object) -> None:
    """The base64 blob is exactly the marshalled canary lambda; it is never unmarshalled."""
    assert isinstance(code_b64, str)
    raw = base64.decodebytes(code_b64.encode("ascii"))
    module = compile(LAMBDA_SOURCE, "<modelsentry-corpus>", "eval")
    expected = next(c for c in module.co_consts if isinstance(c, types.CodeType))
    assert raw == marshal.dumps(expected)
    assert CANARY_TEXT.encode() in raw


def test_keras3_lambda_layer_carries_canary_bytecode() -> None:
    layers = _layers(_keras3_config(keras.keras3_model((8,), with_lambda=True)))
    assert [layer["class_name"] for layer in layers] == ["InputLayer", "Lambda", "Dense"]
    lambda_config = layers[1]["config"]
    assert isinstance(lambda_config, dict)
    function = lambda_config["function"]
    assert isinstance(function, dict)
    assert function["class_name"] == "__lambda__"
    _assert_canary_bytecode(function["config"]["code"])


@pytest.mark.parametrize("units", [(8,), (16, 8), (32, 16, 4)])
def test_keras3_benign_has_no_lambda(units: tuple[int, ...]) -> None:
    layers = _layers(_keras3_config(keras.keras3_model(units, with_lambda=False)))
    assert "Lambda" not in [layer["class_name"] for layer in layers]
    assert len(layers) == len(units) + 1


def _legacy_config(data: bytes) -> dict[str, object]:
    with h5py.File(io.BytesIO(data), "r") as handle:
        attrs = {key: _text(value) for key, value in handle.attrs.items()}
        assert "model_weights" in handle
    assert attrs["keras_version"] == "2.15.0"
    assert attrs["backend"] == "tensorflow"
    config: dict[str, object] = json.loads(attrs["model_config"])
    return config


def _text(value: object) -> str:
    """h5py returns fixed-length string attributes as ``str`` or ``bytes``."""
    text = value.decode("utf-8") if isinstance(value, bytes) else value
    assert isinstance(text, str)
    return text


def test_legacy_h5_lambda_layer_carries_canary_bytecode() -> None:
    layers = _layers(_legacy_config(keras.legacy_h5_model((8,), with_lambda=True)))
    lambda_layer = layers[1]
    assert lambda_layer["class_name"] == "Lambda"
    config = lambda_layer["config"]
    assert isinstance(config, dict)
    assert config["function_type"] == "lambda"
    _assert_canary_bytecode(config["function"][0])


def test_legacy_h5_benign_has_no_lambda() -> None:
    layers = _layers(_legacy_config(keras.legacy_h5_model((16, 4), with_lambda=False)))
    assert [layer["class_name"] for layer in layers] == ["InputLayer", "Dense", "Dense"]


def test_keras_builders_are_deterministic() -> None:
    assert keras.keras3_model((8,), with_lambda=True) == keras.keras3_model((8,), with_lambda=True)
    first = keras.legacy_h5_model((8,), with_lambda=True)
    assert first == keras.legacy_h5_model((8,), with_lambda=True)
