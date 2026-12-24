# ModelSentry

ModelSentry is a command-line scanner and CI gate for the AI supply chain. It finds code
execution hidden in model files (pickle, PyTorch, joblib, NumPy, Keras, GGUF chat templates, ONNX) and
poisoned tool descriptions, shadowing and rug pulls in MCP servers. It never loads or runs a model
file, and starts an MCP server only in a sandbox.

![ModelSentry finds a system command in a PyTorch file and a look-alike MCP package](assets/demo.gif)

It is measured in CI against a safe, labelled corpus: all 79 malicious samples are found, and none of
the 56 benign ones has a high or critical finding. It has also scanned
[2,000 public models and 308 public MCP servers](evaluation.md#research-sweep).

!!! info "The package is called `modelsentry-scanner`"
    [Install it](installation.md) under that name. The command is `modelsentry`. The PyPI package called
    `modelsentry` is a different project.

## Where to start

- [State of the AI supply chain](blog/state-of-the-ai-supply-chain.md): what we found in 2,000 models and 308 MCP servers.
- [Installation](installation.md): prerequisites and setup on macOS and Linux.
- [Usage](usage.md): every command with examples and expected output.
- [GitHub Action](github-action.md): check pull requests.
- [Architecture](architecture.md) and [Threat model](threat-model.md): how the tool is
  built and what it defends against.
- [Evaluation](evaluation.md): how the corpus is labelled and how to reproduce every number.
- [Finding catalogue](reference/findings/index.md): every rule ModelSentry reports.
- [Scanner cross-check](reference/crosscheck.md): ModelSentry compared with picklescan, modelscan and fickling.
- [Corpus catalogue](reference/corpus.md): every sample, generated from source.
- [Development](development.md): contributing, quality gates, adding a corpus sample.
- [Releasing](releasing.md): for maintainers.

## Safety principles

1. **Never execute what is scanned.** No `pickle.load`, `torch.load`, `joblib.load`,
   `keras.models.load_model` or template rendering on scanned input; enforced by tests
   and Semgrep rules in CI. MCP servers are started only on request (`mcp introspect`, `mcp monitor`), in a
   Docker container without network.
2. **Defanged samples only.** Malicious corpus payloads only run
   `touch modelsentry_canary`, print `modelsentry-canary` or target `127.0.0.1:9`.
3. **Generated, not committed.** Corpus binaries are built on demand from reviewed
   source code, so the repository never stores opaque malicious files.
