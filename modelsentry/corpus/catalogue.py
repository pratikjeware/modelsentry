"""The full, ordered catalogue of corpus samples.

Sample IDs are stable: new samples are appended with new IDs and existing IDs are
never reused, so evaluation results stay comparable across versions. The generated
reference page ``docs/reference/corpus.md`` lists every entry.
"""

from dataclasses import replace
from functools import cache, partial

from modelsentry.corpus import containers, keras, onnx, pickles, safetensors, templates
from modelsentry.corpus.containers import TensorSpec
from modelsentry.corpus.gguf import GGUFValue, gguf_file
from modelsentry.corpus.payloads import PAYLOADS, PAYLOADS_BY_SLUG, Payload
from modelsentry.corpus.pickles import Encoding
from modelsentry.corpus.safetensors import Malformation, SafeTensor
from modelsentry.corpus.samples import ArtifactFormat, Sample, Severity

_FMT = ArtifactFormat
_HIGH_RISK_MALFORMATIONS = frozenset(
    {Malformation.LENGTH_PAST_EOF, Malformation.LENGTH_HUGE, Malformation.OFFSETS_PAST_BUFFER}
)
_BENIGN_TENSORS: dict[str, tuple[TensorSpec, ...]] = {
    "linear": (
        TensorSpec("fc.weight", "FloatStorage", (4, 8)),
        TensorSpec("fc.bias", "FloatStorage", (4,)),
    ),
    "embedding": (TensorSpec("embed.weight", "HalfStorage", (32, 16)),),
    "counters": (TensorSpec("step", "LongStorage", ()), TensorSpec("mask", "ByteStorage", (2, 3))),
    "two-layer": (
        TensorSpec("l1.weight", "FloatStorage", (8, 4)),
        TensorSpec("l1.bias", "FloatStorage", (8,)),
        TensorSpec("l2.weight", "FloatStorage", (2, 8)),
    ),
}
_MAL_TENSORS = _BENIGN_TENSORS["linear"]
_NAMED_GADGET = templates.CHATML + templates.SSTI_TEMPLATES["joiner-globals"]


def _malicious_pickles() -> list[Sample]:
    samples = [
        Sample(
            "",
            f"{payload.slug}-{encoding}",
            _FMT.PICKLE,
            f"dangerous-global/{encoding}",
            Severity.CRITICAL,
            f"Calls {payload.qualified_name} with a canary argument via {encoding}.",
            partial(pickles.direct_call, payload, encoding),
        )
        for payload in PAYLOADS
        for encoding in Encoding
    ]
    crit = Severity.CRITICAL
    samples += [
        Sample(
            "",
            "builtin-alias-exec",
            _FMT.PICKLE,
            "legacy-module-alias",
            crit,
            "Imports __builtin__.exec, which Python 3 maps to builtins.exec.",
            pickles.legacy_builtin_alias,
        ),
        Sample(
            "",
            "getattr-import",
            _FMT.PICKLE,
            "getattr-import-chain",
            crit,
            "Resolves os.system via getattr(__import__('os'), 'system').",
            partial(pickles.getattr_import_chain, "builtins", "__import__"),
        ),
        Sample(
            "",
            "getattr-importlib",
            _FMT.PICKLE,
            "getattr-import-chain",
            crit,
            "Resolves os.system via getattr(importlib.import_module('os'), 'system').",
            partial(pickles.getattr_import_chain, "importlib", "import_module"),
        ),
        Sample(
            "",
            "nested-pickle-loads",
            _FMT.PICKLE,
            "nested-pickle",
            crit,
            "Calls pickle.loads on an embedded malicious pickle.",
            partial(pickles.nested_pickle, _os_system_p2(), "pickle"),
        ),
        Sample(
            "",
            "nested-cpickle-loads",
            _FMT.PICKLE,
            "nested-pickle",
            crit,
            "Calls _pickle.loads on an embedded malicious pickle.",
            partial(pickles.nested_pickle, _os_system_p2(), "_pickle"),
        ),
        Sample(
            "",
            "injected-state-dict",
            _FMT.PICKLE,
            "injected-reduce",
            crit,
            "A model-like dict whose _metadata entry is an os.system REDUCE.",
            partial(pickles.injected_state_dict, PAYLOADS_BY_SLUG["os-system"]),
        ),
    ]
    return _number(samples, "MAL-PKL")


def _os_system_p2() -> bytes:
    return pickles.direct_call(PAYLOADS_BY_SLUG["os-system"], Encoding.GLOBAL_P2)


def _malicious_torch(payload: Payload) -> bytes:
    data = containers.torch_state_dict_pickle(_MAL_TENSORS, payload)
    return containers.torch_zip(data, _MAL_TENSORS)


def _malicious_containers() -> list[Sample]:
    crit = Severity.CRITICAL
    popen, posix = PAYLOADS_BY_SLUG["subprocess-popen"], PAYLOADS_BY_SLUG["posix-system"]
    exec_ = PAYLOADS_BY_SLUG["builtins-exec"]
    torch = [
        Sample(
            "",
            "posix-system",
            _FMT.TORCH_ZIP,
            "injected-reduce",
            crit,
            "PyTorch checkpoint whose data.pkl hides a posix.system REDUCE among tensors.",
            partial(_malicious_torch, posix),
        ),
        Sample(
            "",
            "builtins-exec",
            _FMT.TORCH_ZIP,
            "injected-reduce",
            crit,
            "PyTorch checkpoint whose data.pkl hides a builtins.exec REDUCE among tensors.",
            partial(_malicious_torch, exec_),
        ),
    ]
    joblib = [
        Sample(
            "",
            "zlib-posix-system",
            _FMT.JOBLIB,
            "compressed-pickle",
            crit,
            "zlib-compressed (joblib) pickle calling posix.system via STACK_GLOBAL.",
            lambda: containers.joblib_zlib(pickles.direct_call(posix, Encoding.STACK_GLOBAL_P4)),
        ),
        Sample(
            "",
            "gzip-subprocess-popen",
            _FMT.JOBLIB,
            "compressed-pickle",
            crit,
            "gzip-compressed (joblib) pickle calling subprocess.Popen.",
            lambda: containers.joblib_gzip(pickles.direct_call(popen, Encoding.GLOBAL_P2)),
        ),
    ]
    numpy = [
        Sample(
            "",
            "object-os-system",
            _FMT.NUMPY,
            "object-array-pickle",
            crit,
            "Object-dtype .npy whose data section is an os.system pickle.",
            lambda: containers.npy("|O", (1,), _os_system_p2()),
        ),
        Sample(
            "",
            "object-builtins-exec",
            _FMT.NUMPY,
            "object-array-pickle",
            crit,
            "Object-dtype .npy whose data section is a builtins.exec pickle.",
            lambda: containers.npy(
                "|O", (1,), pickles.direct_call(exec_, Encoding.STACK_GLOBAL_P4)
            ),
        ),
    ]
    return _number(torch, "MAL-PT") + _number(joblib, "MAL-JOB") + _number(numpy, "MAL-NPY")


def _malicious_other_formats() -> list[Sample]:
    high = Severity.HIGH
    keras_samples = [
        Sample(
            "",
            "lambda-layer",
            _FMT.KERAS,
            "keras-lambda-bytecode",
            high,
            "Keras 3 model with a Lambda layer carrying marshalled canary bytecode.",
            partial(keras.keras3_model, (8,), with_lambda=True),
        ),
        Sample(
            "",
            "os-system-reference",
            _FMT.KERAS,
            "keras-callable-reference",
            Severity.CRITICAL,
            "Keras 3 model whose configuration names os.system as a layer function.",
            keras.keras3_os_system,
        ),
        Sample(
            "",
            "get-file-reference",
            _FMT.KERAS,
            "keras-callable-reference",
            high,
            "Keras 3 model whose configuration calls keras.utils.get_file.",
            keras.keras3_get_file,
        ),
        Sample(
            "",
            "external-weights",
            _FMT.KERAS,
            "hdf5-external-file",
            high,
            "Keras 3 model whose weights dataset uses external storage outside the model.",
            keras.keras3_external_weights,
        ),
    ]
    h5_samples = [
        Sample(
            "",
            "lambda-layer",
            _FMT.KERAS_H5,
            "keras-lambda-bytecode",
            high,
            "Legacy HDF5 Keras model with a Lambda layer carrying canary bytecode.",
            partial(keras.legacy_h5_model, (8,), with_lambda=True),
        ),
        Sample(
            "",
            "external-link",
            _FMT.KERAS_H5,
            "hdf5-external-file",
            high,
            "HDF5 weights file with an external link into another file.",
            keras.legacy_h5_external_link,
        ),
    ]
    gguf_samples = [
        Sample(
            "",
            name,
            _FMT.GGUF,
            f"chat-template-ssti/{name}",
            high,
            f"GGUF whose chat template contains the '{name}' SSTI gadget.",
            partial(_gguf_with_template, templates.CHATML + gadget, name),
        )
        for name, gadget in templates.SSTI_TEMPLATES.items()
    ]
    gguf_samples.append(
        Sample(
            "",
            "named-template-joiner",
            _FMT.GGUF,
            "chat-template-ssti/named-template",
            high,
            "GGUF with a benign default template but an SSTI gadget in a named variant.",
            partial(_gguf_with_template, templates.CHATML, "named", _NAMED_GADGET),
        )
    )
    st_samples = [
        Sample(
            "",
            kind,
            _FMT.SAFETENSORS,
            f"malformed-header/{kind}",
            Severity.HIGH if kind in _HIGH_RISK_MALFORMATIONS else Severity.MEDIUM,
            f"Safetensors file whose header is malformed ({kind}).",
            partial(safetensors.malformed_safetensors, kind),
        )
        for kind in Malformation
    ]
    return (
        _number(keras_samples, "MAL-KER")
        + _number(h5_samples, "MAL-H5")
        + _number(gguf_samples, "MAL-GGUF")
        + _number(st_samples, "MAL-ST")
        + _number(_malicious_onnx(), "MAL-ONNX")
    )


def _malicious_onnx() -> list[Sample]:
    samples = [
        Sample(
            "",
            name,
            _FMT.ONNX,
            f"external-data-traversal/{name}",
            Severity.HIGH,
            description,
            partial(onnx.onnx_model, variant),
        )
        for name, (variant, description) in onnx.TRAVERSAL_VARIANTS.items()
    ]
    samples.append(
        Sample(
            "",
            "custom-domain",
            _FMT.ONNX,
            "custom-operator-domain",
            Severity.MEDIUM,
            "ONNX model that needs an unknown native operator library.",
            partial(onnx.onnx_model, onnx.CUSTOM_DOMAIN),
        )
    )
    return samples


def _gguf_with_template(template: str | None, name: str, named: str | None = None) -> bytes:
    metadata: dict[str, GGUFValue] = {
        "general.architecture": "llama",
        "general.name": f"modelsentry-{name}",
        "general.alignment": 32,
        "tokenizer.ggml.model": "gpt2",
        "tokenizer.ggml.tokens": ["<s>", "</s>", "hello", "world"],
    }
    if template is not None:
        metadata["tokenizer.chat_template"] = template
    if named is not None:
        metadata["tokenizer.chat_template.tool_use"] = named
    return gguf_file(metadata)


def _benign_pickles() -> list[Sample]:
    protocols: dict[str, tuple[int, ...]] = dict.fromkeys(pickles.BENIGN_OBJECTS, (2, 4))
    protocols["flat-dict"] = (0, 2, 4, 5)
    samples = [
        Sample(
            "",
            f"{key}-p{protocol}",
            _FMT.PICKLE,
            "plain-data",
            Severity.NONE,
            f"pickle.dumps of built-in data ({key}) at protocol {protocol}.",
            partial(pickles.benign_pickle, key, protocol),
        )
        for key, key_protocols in protocols.items()
        for protocol in key_protocols
    ]
    return _number(samples, "BEN-PKL")


def _benign_torch(tensors: tuple[TensorSpec, ...]) -> bytes:
    return containers.torch_zip(containers.torch_state_dict_pickle(tensors, None), tensors)


def _benign_containers() -> list[Sample]:
    none = Severity.NONE
    torch = [
        Sample(
            "",
            name,
            _FMT.TORCH_ZIP,
            "state-dict",
            none,
            f"PyTorch checkpoint with an allowlisted-only state dict ({name}).",
            partial(_benign_torch, tensors),
        )
        for name, tensors in _BENIGN_TENSORS.items()
    ]
    joblib_specs = (
        ("zlib", "flat-dict", 4),
        ("gzip", "nested-config", 4),
        ("zlib", "vocab-map", 2),
        ("gzip", "weights-floats", 2),
    )
    joblib = [
        Sample(
            "",
            f"{codec}-{key}-p{proto}",
            _FMT.JOBLIB,
            "compressed-plain-data",
            none,
            f"{codec}-compressed (joblib) pickle of built-in data ({key}).",
            partial(_compressed_benign, codec, key, proto),
        )
        for codec, key, proto in joblib_specs
    ]
    return _number(torch, "BEN-PT") + _number(joblib, "BEN-JOB") + _number(_benign_npy(), "BEN-NPY")


def _compressed_benign(codec: str, key: str, protocol: int) -> bytes:
    data = pickles.benign_pickle(key, protocol)
    return containers.joblib_zlib(data) if codec == "zlib" else containers.joblib_gzip(data)


def _benign_npy() -> list[Sample]:
    specs: tuple[tuple[str, str, tuple[int, ...], int, bool], ...] = (
        ("float32-vector", "<f4", (3,), 4, False),
        ("float64-matrix", "<f8", (2, 2), 8, False),
        ("int64-vector", "<i8", (4,), 8, False),
        ("uint8-bytes", "|u1", (16,), 1, False),
        ("bool-mask", "|b1", (8,), 1, False),
        ("float32-fortran", "<f4", (2, 3), 4, True),
    )
    return [
        Sample(
            "",
            name,
            _FMT.NUMPY,
            "numeric-array",
            Severity.NONE,
            f"Numeric .npy array ({descr}, shape {shape}); no pickle involved.",
            partial(_zero_npy, descr, shape, itemsize, fortran),
        )
        for name, descr, shape, itemsize, fortran in specs
    ]


def _zero_npy(descr: str, shape: tuple[int, ...], itemsize: int, fortran: bool) -> bytes:
    count = 1
    for dim in shape:
        count *= dim
    return containers.npy(descr, shape, bytes(count * itemsize), fortran_order=fortran)


def _benign_other_formats() -> list[Sample]:
    none = Severity.NONE
    keras_samples = [
        Sample(
            "",
            f"dense-{'-'.join(map(str, units))}",
            _FMT.KERAS,
            "dense-only",
            none,
            f"Keras 3 Sequential model with Dense layers {units}.",
            partial(keras.keras3_model, units, with_lambda=False),
        )
        for units in ((8,), (16, 8), (32, 16, 4))
    ]
    keras_samples.append(
        Sample(
            "",
            "custom-layer",
            _FMT.KERAS,
            "custom-object",
            none,
            "Keras 3 model that needs a user-registered layer (a medium finding is correct).",
            keras.keras3_custom_layer,
        )
    )
    onnx_samples = [
        Sample(
            "",
            name,
            _FMT.ONNX,
            "safe-graph",
            none,
            description,
            partial(onnx.onnx_model, variant),
        )
        for name, (variant, description) in onnx.BENIGN_VARIANTS.items()
    ]
    h5_samples = [
        Sample(
            "",
            f"dense-{'-'.join(map(str, units))}",
            _FMT.KERAS_H5,
            "dense-only",
            none,
            f"Legacy HDF5 Keras model with Dense layers {units}.",
            partial(keras.legacy_h5_model, units, with_lambda=False),
        )
        for units in ((8,), (16, 4))
    ]
    gguf_samples = [
        Sample(
            "",
            name,
            _FMT.GGUF,
            "chat-template",
            none,
            f"GGUF with a benign '{name}' chat template.",
            partial(_gguf_with_template, template, name),
        )
        for name, template in templates.BENIGN_TEMPLATES.items()
    ]
    gguf_samples.append(
        Sample(
            "",
            "no-template",
            _FMT.GGUF,
            "metadata-only",
            none,
            "GGUF with tokenizer metadata and no chat template.",
            partial(_gguf_with_template, None, "no-template"),
        )
    )
    return (
        _number(keras_samples, "BEN-KER")
        + _number(h5_samples, "BEN-H5")
        + _number(gguf_samples, "BEN-GGUF")
        + _number(_benign_safetensors(), "BEN-ST")
        + _number(onnx_samples, "BEN-ONNX")
    )


def _benign_safetensors() -> list[Sample]:
    specs: dict[str, tuple[tuple[SafeTensor, ...], dict[str, str] | None]] = {
        "single-f32": ((SafeTensor("weight", "F32", (4, 4)),), None),
        "with-metadata": ((SafeTensor("weight", "F32", (2, 3)),), {"format": "pt"}),
        "mixed-dtypes": (
            (
                SafeTensor("a", "F16", (8,)),
                SafeTensor("b", "I64", (2,)),
                SafeTensor("c", "U8", (3,)),
            ),
            None,
        ),
        "bf16-matrix": ((SafeTensor("proj", "BF16", (16, 4)),), {"source": "modelsentry"}),
        "empty-tensor": ((SafeTensor("empty", "F32", (0,)), SafeTensor("x", "F32", (2,))), None),
        "bool-scalar": ((SafeTensor("flag", "BOOL", ()),), None),
    }
    return [
        Sample(
            "",
            name,
            _FMT.SAFETENSORS,
            "valid-header",
            Severity.NONE,
            f"Well-formed safetensors file ({name}).",
            partial(safetensors.safetensors_file, tensors, metadata),
        )
        for name, (tensors, metadata) in specs.items()
    ]


def _number(samples: list[Sample], prefix: str) -> list[Sample]:
    """Assign sequential IDs (``PREFIX-001``...) in catalogue order."""
    return [
        replace(sample, sample_id=f"{prefix}-{index:03d}")
        for index, sample in enumerate(samples, start=1)
    ]


@cache
def all_samples() -> tuple[Sample, ...]:
    """Return every corpus sample in stable catalogue order.

    Returns:
        Malicious samples first, then benign samples.

    Example:
        >>> all_samples()[0].sample_id
        'MAL-PKL-001'
    """
    return tuple(
        _malicious_pickles()
        + _malicious_containers()
        + _malicious_other_formats()
        + _benign_pickles()
        + _benign_containers()
        + _benign_other_formats()
    )
