"""Analyse Keras model configurations and HDF5 files without building the model.

A Keras model is mostly a JSON configuration naming the objects to construct. Keras 3
stores it as ``config.json`` in the ``.keras`` zip; the legacy format stores it in the
``model_config`` attribute of an HDF5 file. Loading runs code when the configuration

* carries Python bytecode (``Lambda`` layers, ``marshal`` data) or a pickled torch
  module (``TorchModuleWrapper``);
* names a dangerous callable by module and name, which early Keras 3 versions imported
  and called even in safe mode (CVE-2025-1550), or a Keras helper such as ``get_file``
  (CVE-2025-8747);
* needs custom classes, which the user must register, so their code runs too.

HDF5 files can additionally pull in *other* files through external links, external
storage and virtual datasets (CVE-2026-1669), and lookup layers accept a path or URL as
their vocabulary (CVE-2025-12058).

Object semantics were checked against ``serialization_lib.py``, ``lambda_layer.py`` and
``torch_utils.py`` of Keras (commit dc01a0a) and the legacy savers of tf-keras (commit
3e63da5). Configurations are parsed as plain JSON; HDF5 files are opened read-only with
h5py and only attributes, links and dataset *properties* are read, never tensor data.
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

import h5py

from modelsentry.findings import Finding, Severity
from modelsentry.models.keras_policy import KerasPolicy, keras_policy
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.policy import Verdict
from modelsentry.models.text import shorten
from modelsentry.rules import (
    FMT_MALFORMED_CONTAINER,
    KER_BYTECODE,
    KER_CUSTOM_OBJECT,
    KER_DANGEROUS_CALLABLE,
    KER_EXTERNAL_FILE,
    SCAN_LIMIT,
    Rule,
)

MAX_CONFIG_BYTES = 64 * 1024 * 1024
"""Longest JSON configuration that is analysed."""

_CONFIG_ATTRIBUTES = ("model_config", "training_config")
_FUNCTION = "function"
_LAMBDA_TYPE = "lambda"
# Errors h5py raises for corrupt or inconsistent files (it maps the HDF5 error stack to
# these types; checked with h5py 3.16.0).
_HDF5_ERRORS = (OSError, KeyError, RuntimeError, ValueError, TypeError)


@dataclass(frozen=True, slots=True)
class KerasConfigReport:
    """Result of analysing one configuration.

    Attributes:
        objects: Serialized Keras objects seen; 0 means the JSON is not a Keras config.
        findings: Findings, one per rule and named object.
    """

    objects: int
    findings: tuple[Finding, ...]


def scan_keras_config(raw: bytes | str, ctx: StreamContext) -> KerasConfigReport:
    """Analyse a serialized Keras configuration.

    Args:
        raw: JSON text.
        ctx: Location and the pickle import policy (its deny list also applies here).

    Returns:
        The number of Keras objects and the findings.

    Example:
        >>> from modelsentry.models.limits import ScanLimits
        >>> from modelsentry.models.policy import default_policy
        >>> ctx = StreamContext("config.json", None, default_policy(), ScanLimits())
        >>> gadget = '{"class_name": "function", "config": "system", "module": "os"}'
        >>> [f.rule_id for f in scan_keras_config(gadget, ctx).findings]
        ['MS-KER-002']
    """
    try:
        root = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        message = f"malformed Keras configuration: {shorten(str(exc))}"
        return KerasConfigReport(0, (ctx.finding(FMT_MALFORMED_CONTAINER, message),))
    analysis = _ConfigAnalysis(ctx, keras_policy())
    objects = 0
    for item in _serialized_objects(root):
        objects += 1
        analysis.check(item)
    return KerasConfigReport(objects, tuple(analysis.findings.values()))


@dataclass(frozen=True, slots=True)
class _KerasObject:
    """One ``{"class_name": ..., "config": ...}`` dictionary."""

    class_name: str
    fields: dict[str, object]

    @property
    def config(self) -> dict[str, object]:
        inner = self.fields.get("config")
        return inner if isinstance(inner, dict) else {}

    @property
    def target(self) -> str:
        """The class or function that Keras looks up."""
        for key in ("config", "registered_name"):
            value = self.fields.get(key)
            if self.class_name == _FUNCTION and isinstance(value, str):
                return value
        return self.class_name

    @property
    def label(self) -> str:
        name = self.config.get("name")
        return f"{self.class_name} {name!r}" if isinstance(name, str) else self.class_name


def _serialized_objects(root: object) -> Iterator[_KerasObject]:
    """Yield every serialized object at any depth, in document order."""
    stack = [root]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            class_name = value.get("class_name")
            if isinstance(class_name, str):
                yield _KerasObject(class_name, value)
            stack.extend(reversed(value.values()))
        elif isinstance(value, list):
            stack.extend(reversed(value))


@dataclass
class _ConfigAnalysis:
    """Checks applied to each serialized object."""

    ctx: StreamContext
    policy: KerasPolicy
    findings: dict[tuple[str, str], Finding] = field(default_factory=dict)

    def check(self, item: _KerasObject) -> None:
        self._check_code(item)
        self._check_files(item)
        self._check_reference(item)

    def _check_code(self, item: _KerasObject) -> None:
        if item.class_name == "__lambda__" or _legacy_bytecode(item):
            self._add(KER_BYTECODE, f"{item.label} carries Python bytecode", item.label)
        elif item.class_name == "TorchModuleWrapper" and isinstance(item.config.get("module"), str):
            message = f"{item.label} carries a pickled torch module"
            self._add(KER_BYTECODE, message, item.label)
        symbol = item.config.get(_FUNCTION)
        if item.class_name == "TFOpLambda" and symbol in self.policy.tensorflow_io_symbols:
            message = f"{item.label} calls the TensorFlow file or code API {symbol}"
            self._add(KER_DANGEROUS_CALLABLE, message, f"tf.{symbol}", Severity.HIGH)

    def _check_files(self, item: _KerasObject) -> None:
        source = item.config.get("vocabulary")
        if item.class_name == "TFSMLayer":
            source = item.config.get("filepath")
        if isinstance(source, str):
            message = f"{item.label} reads the external file {shorten(source)!r}"
            self._add(KER_EXTERNAL_FILE, message, source)

    def _check_reference(self, item: _KerasObject) -> None:
        if item.class_name.startswith("__") and "spec_name" not in item.fields:
            return  # Markers such as __tensor__ or __lambda__ name no class.
        module = item.fields.get("module")
        if isinstance(module, str) and module:
            self._check_module(item, module)
        elif "module" in item.fields or item.class_name not in self.policy.builtin_classes:
            name = item.fields.get("registered_name")
            self._custom(item, name if isinstance(name, str) else item.target)
        elif item.class_name == "Lambda" and isinstance(item.config.get(_FUNCTION), str):
            self._custom(item, str(item.config[_FUNCTION]))

    def _check_module(self, item: _KerasObject, module: str) -> None:
        name = item.target
        qualified = f"{module}.{name}"
        if module.split(".", maxsplit=1)[0] in self.policy.trusted_packages:
            if name in self.policy.non_modeling_functions:
                message = f"configuration calls the non-modeling Keras function {qualified}"
                self._add(KER_DANGEROUS_CALLABLE, message, qualified, Severity.HIGH)
            return
        verdict = self.ctx.policy.classify(module, name)
        if verdict.verdict is Verdict.DENY:
            message = f"configuration references {shorten(qualified)}"
            self._add(KER_DANGEROUS_CALLABLE, message, qualified, verdict.severity)
        elif module != "builtins" or item.class_name != _FUNCTION:
            # Keras up to 3.15 writes its own functions ("relu") with module "builtins".
            self._custom(item, qualified)

    def _custom(self, item: _KerasObject, name: str) -> None:
        kind = _FUNCTION if item.class_name in {_FUNCTION, "Lambda"} else "class"
        message = f"model needs the custom {kind} {shorten(name)}"
        self._add(KER_CUSTOM_OBJECT, message, name)

    def _add(self, rule: Rule, message: str, name: str, severity: Severity | None = None) -> None:
        finding = self.ctx.finding(rule, message, severity=severity, object=shorten(name))
        self.findings.setdefault((rule.rule_id, name), finding)


def _legacy_bytecode(item: _KerasObject) -> bool:
    """A tf-keras ``Lambda`` with a marshalled function, output shape or mask."""
    if item.class_name != "Lambda":
        return False
    return any(
        item.config.get(f"{key}_type") == _LAMBDA_TYPE for key in (_FUNCTION, "output_shape")
    ) or any(_is_dumped(item.config.get(key)) for key in (_FUNCTION, "output_shape", "mask"))


def _is_dumped(value: object) -> bool:
    """Whether ``value`` is a ``func_dump`` triple: base64 code, defaults, closure."""
    return isinstance(value, list) and bool(value) and isinstance(value[0], str)


def scan_hdf5(handle: BinaryIO, ctx: StreamContext) -> tuple[bool, list[Finding]]:
    """Analyse an HDF5 file: its Keras configuration and references to other files.

    Args:
        handle: Seekable binary file.
        ctx: Location, policy and limits.

    Returns:
        Whether the file holds a legacy Keras model, and the findings.
    """
    findings: list[Finding] = []
    is_model = False
    try:
        with h5py.File(handle, "r") as root:
            for name in _CONFIG_ATTRIBUTES:
                if name in root.attrs:
                    is_model = True
                    findings.extend(_scan_attribute(root.attrs[name], ctx.nested(name)))
            findings.extend(_external_references(root, ctx))
    except _HDF5_ERRORS as exc:
        message = f"malformed HDF5: {shorten(str(exc))}"
        findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, message))
    return is_model, findings


def _scan_attribute(value: object, ctx: StreamContext) -> list[Finding]:
    if not isinstance(value, bytes | str):
        message = f"malformed Keras configuration: attribute is {type(value).__name__}"
        return [ctx.finding(FMT_MALFORMED_CONTAINER, message)]
    if len(value) > MAX_CONFIG_BYTES:
        message = f"Keras configuration limit of {MAX_CONFIG_BYTES} bytes reached"
        return [ctx.finding(SCAN_LIMIT, message)]
    return list(scan_keras_config(value, ctx).findings)


def _external_references(root: h5py.Group, ctx: StreamContext) -> list[Finding]:
    """Walk all objects reachable through hard links and report outside references."""
    findings: list[Finding] = []
    visited = 0
    seen = {_address(root)}
    groups = [root]
    while groups:
        group = groups.pop()
        for name in group:
            visited += 1
            if visited > ctx.limits.max_members:
                message = f"limit of {ctx.limits.max_members} HDF5 objects reached"
                return [*findings, ctx.finding(SCAN_LIMIT, message)]
            path = f"{group.name.rstrip('/')}/{name}"
            link = group.get(name, getlink=True)
            if isinstance(link, h5py.ExternalLink):
                findings.append(_external(ctx, path, "links to", link.filename))
            if not isinstance(link, h5py.HardLink):
                continue
            item = group[name]
            if isinstance(item, h5py.Dataset):
                sources = _dataset_files(item)
                findings.extend(_external(ctx, path, "stores data in", s) for s in sources)
            elif isinstance(item, h5py.Group) and _address(item) not in seen:
                seen.add(_address(item))
                groups.append(item)
    return findings


def _address(group: h5py.Group) -> int:
    """File address that identifies a group, so that link cycles are visited once."""
    return int(h5py.h5o.get_info(group.id).addr)


def _dataset_files(dataset: h5py.Dataset) -> list[str]:
    """Other files a dataset reads from (external storage or virtual sources)."""
    files = [str(entry[0]) for entry in dataset.external or ()]
    if dataset.is_virtual:
        files.extend(s.file_name for s in dataset.virtual_sources() if s.file_name != ".")
    return sorted(set(files))


def _external(ctx: StreamContext, path: str, relation: str, filename: str) -> Finding:
    message = f"HDF5 object {shorten(path)} {relation} the external file {shorten(filename)!r}"
    return ctx.finding(KER_EXTERNAL_FILE, message, object=shorten(path), file=shorten(filename))
