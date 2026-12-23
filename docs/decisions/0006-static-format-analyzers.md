# 0006: Static analyzers for Keras, GGUF, ONNX and safetensors

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

M2 must cover the model formats that are not pickles. The plan (README section 4)
named the `gguf` package for GGUF metadata and the `onnx` package for ONNX graphs.
Checking both against our threat model showed two problems:

- `gguf.GGUFReader` memory-maps the file, builds an object for every array element and
  tensor, and raises on malformed input at the first problem. Hostile counts are
  followed as given, and a file that fails to parse yields no partial result.
- `onnx.load` materialises the whole protobuf message, tensor data included, in
  native code. By default it then *opens the external data files the model names*,
  which is the very behaviour we want to report.

Facts were checked on 2026-12-23 against the sources: ggml `docs/gguf.md`
(1b7fc2e), `onnx/onnx-ml.proto` (ad0329d), safetensors `tensor.rs` (8265111), Keras
`serialization_lib.py` (dc01a0a), tf-keras (3e63da5) and Jinja 3.1.6.

## Decision

1. **Own streaming parsers for GGUF metadata, protobuf wire format and safetensors
   headers.** Each is small, reads through `BoundedReader` or by seeking, never
   allocates from an untrusted length, and turns every inconsistency into a finding.
   `gguf`, `onnx` and `safetensors` stay **development** dependencies: the tests use
   them to prove that corpus files are real and that our field numbers match the
   official schema.
2. **ONNX detection by structure.** ONNX has no magic number, so a file of unknown
   format counts as ONNX when it is a well-formed `ModelProto` with a well-formed graph.
3. **Chat templates are parsed, never rendered.** `jinja2.Environment().parse` builds
   the syntax tree. The analyzer folds constant strings (concatenation, `join`,
   `reverse`, slices, `set` variables) so that an assembled `__globals__` is still
   seen. An access name that cannot be determined is a medium finding by itself.
   `jinja2` therefore becomes a runtime dependency.
4. **Known templates by hash.** `policies/chat_templates.yaml` holds the SHA-256 of 88
   published templates. An unknown template is informational. The plan also asked for a
   *normalised diff* against the library; it would need the full text of every
   template and adds no detection, so only the hash of the normalised text is compared.
5. **Keras configurations are checked by meaning, not by class name alone.** Bytecode
   and pickled torch modules are high. A callable reference is classified with the
   **pickle policy's deny list**, so there is one list of dangerous Python callables.
   Classes outside `policies/keras.yaml` are medium, like unknown pickle imports.
6. **HDF5 is read with `h5py`**, as planned: attributes, link types and dataset
   creation properties only. The format is too complex to re-implement safely.
7. **Unknown files are tried as every format that can start with arbitrary bytes**
   (ONNX, HDF5 behind a user block, zip with a prefix, protocol 0/1 pickles) and every
   match is analysed, so a polyglot cannot hide behind its first interpretation.

## Consequences

- No scanned byte reaches a third-party model loader. The remaining native parsers
  are `h5py` (HDF5) and `yara-python`; both run in-process, which the
  [threat model](../threat-model.md#residual-risks-m2) lists as a residual risk.
- We maintain the parsers. Tests compare them with the reference packages, so a
  schema change shows up when the development dependencies are upgraded.
- The GGUF tensor table is not validated, and TensorFlow SavedModel is not analysed.
