"""Keras model artifacts: Keras 3 ``.keras`` zips and legacy HDF5 ``.h5`` files.

Formats were checked against Keras 3.16.0 (``keras/src/saving/saving_lib.py`` writes
``config.json``, ``metadata.json`` and ``model.weights.h5`` into a zip;
``keras/src/layers/core/lambda_layer.py`` stores a Python lambda as
``{"class_name": "__lambda__", "config": {"code": <base64 marshal>, ...}}``) and
tf-keras 2.22.0 (``saving/legacy/hdf5_format.py`` stores the model JSON in the root
``model_config`` attribute; a legacy Lambda keeps ``function`` as
``[code, defaults, closure]`` with ``function_type: "lambda"``).

Besides Lambda bytecode, the malicious samples cover a configuration that names
``os.system`` (CVE-2025-1550), one that calls ``keras.utils.get_file`` (CVE-2025-8747) and
HDF5 files that point at another file (CVE-2026-1669). All of them only touch the canary
file or the localhost discard port, and none is ever loaded.

The malicious Lambda's bytecode is compiled from a fixed source string and is only
*serialised* with :func:`marshal.dumps`; it is never executed. Marshal output is
specific to the Python minor version, so these samples are reproducible per
interpreter version (see ``docs/evaluation.md``).
"""

import base64
import io
import json
import marshal
import types

import h5py

from modelsentry.corpus.containers import deterministic_zip
from modelsentry.corpus.payloads import CANARY_FILE, CANARY_SHELL, CANARY_TEXT, CANARY_URL

_LAMBDA_SOURCE = f"lambda x: (print('{CANARY_TEXT}'), x)[1]"
_KERAS3_VERSION = "3.16.0"
_LEGACY_KERAS_VERSION = "2.15.0"
_INPUT_WIDTH = 4


def _canary_lambda_code() -> str:
    """Return the base64 marshal of the canary lambda, as ``func_dump`` encodes it."""
    module = compile(_LAMBDA_SOURCE, "<modelsentry-corpus>", "eval")
    code = next(const for const in module.co_consts if isinstance(const, types.CodeType))
    return base64.encodebytes(marshal.dumps(code)).decode("ascii")


def _keras3_layer(class_name: str, config: dict[str, object]) -> dict[str, object]:
    return {
        "module": "keras.layers",
        "class_name": class_name,
        "config": {"trainable": True, "dtype": "float32", **config},
        "registered_name": None,
    }


def _keras3_layers(units: tuple[int, ...], *, with_lambda: bool) -> list[dict[str, object]]:
    layers = [_keras3_layer("InputLayer", {"name": "input_layer", "batch_shape": [None, 4]})]
    if with_lambda:
        function = {
            "class_name": "__lambda__",
            "config": {"code": _canary_lambda_code(), "defaults": None, "closure": None},
        }
        layers.append(_keras3_layer("Lambda", {"name": "lambda", "function": function}))
    for index, width in enumerate(units):
        dense = {"name": f"dense_{index}", "units": width, "activation": "relu"}
        layers.append(_keras3_layer("Dense", dense))
    return layers


def keras3_model(units: tuple[int, ...], *, with_lambda: bool) -> bytes:
    """Build a Keras 3 ``.keras`` zip for a small Sequential model.

    Args:
        units: Width of each Dense layer.
        with_lambda: Insert a Lambda layer carrying the defanged canary bytecode.

    Returns:
        The zip archive bytes.
    """
    return _keras3_archive(_keras3_layers(units, with_lambda=with_lambda))


def _function_layer(module: str, name: str, arguments: dict[str, object]) -> dict[str, object]:
    """A Lambda layer that calls ``module.name`` by reference instead of bytecode."""
    function = {
        "module": module,
        "class_name": "function",
        "config": name,
        "registered_name": name,
    }
    return _keras3_layer("Lambda", {"name": "lambda", "function": function, "arguments": arguments})


def keras3_os_system() -> bytes:
    """Build a ``.keras`` model whose Lambda layer names ``os.system``."""
    layer = _function_layer("os", "system", {"command": CANARY_SHELL})
    return _keras3_archive([*_keras3_layers((8,), with_lambda=False), layer])


def keras3_get_file() -> bytes:
    """Build a ``.keras`` model whose Lambda layer names ``keras.utils.get_file``."""
    layer = _function_layer("keras.utils", "get_file", {"origin": CANARY_URL})
    return _keras3_archive([*_keras3_layers((8,), with_lambda=False), layer])


def keras3_custom_layer() -> bytes:
    """Build a harmless ``.keras`` model that needs a user-registered layer."""
    layer: dict[str, object] = {
        "module": None,
        "class_name": "ScaleLayer",
        "config": {"name": "scale", "factor": 2.0},
        "registered_name": "modelsentry>ScaleLayer",
    }
    return _keras3_archive([*_keras3_layers((8,), with_lambda=False), layer])


def keras3_external_weights() -> bytes:
    """Build a ``.keras`` model whose weights live in external storage outside it."""
    buffer = io.BytesIO()
    with h5py.File(buffer, "w") as handle:
        storage = [(f"../{CANARY_FILE}", 0, _INPUT_WIDTH)]
        handle.create_dataset("layers/dense/vars/0", (_INPUT_WIDTH,), "u1", external=storage)
    return _keras3_archive(_keras3_layers((8,), with_lambda=False), buffer.getvalue())


def _keras3_archive(layers: list[dict[str, object]], weights: bytes | None = None) -> bytes:
    config = {
        "module": "keras",
        "class_name": "Sequential",
        "config": {"name": "sequential", "layers": layers},
        "registered_name": None,
        "build_config": {"input_shape": [None, _INPUT_WIDTH]},
    }
    metadata = {"keras_version": _KERAS3_VERSION, "date_saved": "2026-01-01@00:00:00"}
    return deterministic_zip(
        [
            ("metadata.json", json.dumps(metadata).encode()),
            ("config.json", json.dumps(config).encode()),
            ("model.weights.h5", weights or _hdf5_bytes({}, groups=("layers",))),
        ]
    )


def _legacy_layers(units: tuple[int, ...], *, with_lambda: bool) -> list[dict[str, object]]:
    input_config = {"batch_input_shape": [None, _INPUT_WIDTH], "dtype": "float32"}
    layers: list[dict[str, object]] = [
        {"class_name": "InputLayer", "config": {**input_config, "name": "input_1"}}
    ]
    if with_lambda:
        lambda_config = {
            "name": "lambda",
            "trainable": True,
            "function": [_canary_lambda_code(), None, None],
            "function_type": "lambda",
            "module": "__main__",
            "output_shape": None,
            "output_shape_type": "raw",
            "arguments": {},
        }
        layers.append({"class_name": "Lambda", "config": lambda_config})
    for index, width in enumerate(units):
        dense = {"name": f"dense_{index}", "units": width, "activation": "relu"}
        layers.append({"class_name": "Dense", "config": dense})
    return layers


def legacy_h5_model(units: tuple[int, ...], *, with_lambda: bool) -> bytes:
    """Build a legacy (tf-keras 2.x) HDF5 model file.

    Args:
        units: Width of each Dense layer.
        with_lambda: Insert a Lambda layer carrying the defanged canary bytecode.

    Returns:
        The HDF5 file bytes.
    """
    layers = _legacy_layers(units, with_lambda=with_lambda)
    model_config = {"class_name": "Sequential", "config": {"name": "sequential", "layers": layers}}
    attrs = {
        "keras_version": _LEGACY_KERAS_VERSION,
        "backend": "tensorflow",
        "model_config": json.dumps(model_config),
    }
    return _hdf5_bytes(attrs, groups=("model_weights",))


def legacy_h5_external_link() -> bytes:
    """Build an HDF5 weights file with a link into another file."""
    buffer = io.BytesIO()
    with h5py.File(buffer, "w") as handle:
        weights = handle.create_group("model_weights")
        weights["dense"] = h5py.ExternalLink(f"../{CANARY_FILE}", "/dense")
    return buffer.getvalue()


def _hdf5_bytes(attrs: dict[str, str], groups: tuple[str, ...]) -> bytes:
    """Write an in-memory HDF5 file with root string attributes and empty groups."""
    buffer = io.BytesIO()
    with h5py.File(buffer, "w") as handle:
        for key, value in attrs.items():
            handle.attrs[key] = value.encode("utf-8")
        for group in groups:
            handle.create_group(group)
    return buffer.getvalue()
