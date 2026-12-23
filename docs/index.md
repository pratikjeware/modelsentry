# ModelSentry

ModelSentry is a command-line scanner and CI gate for the AI supply chain. It will
find code execution hidden in model files (pickle, PyTorch, joblib, NumPy, Keras,
GGUF chat templates, ONNX) and poisoned tool descriptions, shadowing and rug pulls in MCP
servers, without ever loading or running the artifact it inspects.

!!! info "Project status: milestone M2 complete"
    M0 delivered the foundations: the project scaffold, every CI quality gate and a
    **safe, labelled sample corpus**, now 79 malicious (defanged) and 56 benign
    artifacts. M1 added the **pickle scanner** (`modelsentry scan`) for raw pickles,
    PyTorch, joblib and NumPy files. M2 adds **Keras, GGUF, ONNX and safetensors**
    analysis and **YARA rules**: all 79 malicious samples are detected, with no high or
    critical finding on any benign one. MCP server scanning follows in M3; see the [roadmap](https://github.com/pratikjeware/modelsentry#7-milestone-based-implementation-plan).

## Where to start

- [Installation](installation.md): prerequisites and setup on macOS and Linux.
- [Usage](usage.md): every command with examples and expected output.
- [Architecture](architecture.md) and [Threat model](threat-model.md): how the tool is
  built and what it defends against.
- [Evaluation](evaluation.md): how the corpus is labelled and how to reproduce every number.
- [Finding catalogue](reference/findings/index.md): every rule ModelSentry reports.
- [Scanner cross-check](reference/crosscheck.md): ModelSentry compared with picklescan, modelscan and fickling.
- [Corpus catalogue](reference/corpus.md): every sample, generated from source.
- [Development](development.md): contributing, quality gates, adding a corpus sample.

## Safety principles

1. **Never execute what is scanned.** No `pickle.load`, `torch.load`, `joblib.load`,
   `keras.models.load_model` or template rendering on scanned input; enforced by tests
   and Semgrep rules in CI.
2. **Defanged samples only.** Malicious corpus payloads only run
   `touch modelsentry_canary`, print `modelsentry-canary` or target `127.0.0.1:9`.
3. **Generated, not committed.** Corpus binaries are built on demand from reviewed
   source code, so the repository never stores opaque malicious files.
