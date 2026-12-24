# Architecture Decision Records

Each non-trivial choice is recorded as an ADR (`NNNN-title.md`) with its context,
decision and consequences. ADRs are immutable once accepted; a change of mind is a
new ADR that supersedes the old one.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-tooling-and-quality-gates.md) | Tooling and quality gates | Accepted |
| [0002](0002-generated-corpus.md) | Generated, defanged corpus built from code | Accepted |
| [0003](0003-synthetic-benign-corpus.md) | Synthetic benign corpus for M0 | Accepted |
| [0004](0004-static-pickle-analyzer.md) | Static pickle analyzer | Accepted |
| [0005](0005-external-crosscheck.md) | Cross-checking against external scanners | Accepted |
| [0006](0006-static-format-analyzers.md) | Static analyzers for Keras, GGUF, ONNX and safetensors | Accepted |
| [0007](0007-yara-signatures.md) | YARA rules as a second opinion | Accepted |
| [0008](0008-mcp-configuration-reading.md) | Reading MCP client configurations | Accepted |
| [0009](0009-mcp-description-rules.md) | Rules for poisoned MCP definitions | Accepted |
| [0010](0010-mcp-package-checks.md) | Offline checks of MCP packages | Accepted |
| [0011](0011-registry-lookups.md) | Registry and vulnerability lookups | Accepted |
| [0012](0012-mcp-source-rules.md) | Searching MCP server source code with Semgrep | Accepted |
| [0013](0013-sandboxed-introspection.md) | Asking MCP servers in a Docker sandbox | Accepted |
| [0014](0014-pinned-definitions.md) | Pinning what a server offers | Accepted |
| [0015](0015-behaviour-monitoring.md) | Watching what a running server does | Accepted |
| [0016](0016-report-formats.md) | SARIF and CycloneDX reports | Accepted |
| [0017](0017-policy-and-github-action.md) | Policy file, scanning changes and the GitHub Action | Accepted |
| [0018](0018-research-sweep.md) | Tools for the research sweep | Accepted |
| [0019](0019-release-1-0.md) | Releasing 1.0.0 | Accepted |
| [0020](0020-package-name.md) | The name on PyPI | Accepted |
