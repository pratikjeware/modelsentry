# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- M7: the milestone report.
- M7: [blog post](docs/blog/state-of-the-ai-supply-chain.md) about the research sweep.

## [1.0.0] - 2026-12-24

First release. The package is called `modelsentry-scanner`, the command `modelsentry` (ADR 0020).

### Fixed

- **A wrong checksum in a zip file no longer hides a pickle.** PyTorch may load such files, but
  ModelSentry reported only a medium `MS-FMT-003` and did not analyse the member. Now it does both.
- Zip members that cannot be opened at all, for example because they are marked as encrypted, are a
  high finding instead of a medium one.
- `MCP-SRC-003` no longer reports input for a child process that was started with a copy of the
  environment, a single variable read through another name for `process.env`, or output of the
  server itself. The M6 sweep showed these false alarms.
- Text files that start like `const x = ...` are no longer taken for protocol 0 pickles.
- File names that are not valid UTF-8 no longer stop the table report.
- The sandbox of `modelsentry mcp introspect` no longer shows the server the DNS servers and
  search domains of this machine.
- Report tables no longer interpret text from scanned files as formatting. A file or member
  name such as `[/x]` stopped the report with an error.
- Corpus builds are byte-identical regardless of `PYTHONHASHSEED`: the benign "sets"
  sample (`BEN-PKL-019`, `BEN-PKL-020`) no longer pickles a set of strings, whose order
  follows the per-process string hash. A test guards against string sets in benign data.

### Changed

- **The GitHub Action moved to the root of the repository**, as the GitHub Marketplace requires. Replace
  `pratikjeware/modelsentry/action@...` with `pratikjeware/modelsentry@...` (ADR 0019).
- **Own policy files now add to the built-in pickle lists** instead of replacing them. Set
  `replace_built_in: true` for the old behaviour.
- Git LFS pointers are a high finding (`MS-SCAN-002`) instead of an unknown format.
- Locations of `modelsentry mcp source` name the file and line (`server/app.py:9`). JSON reports
  have a new field `line` in every location.
- `modelsentry evaluate` scores every corpus format (79 malicious, 56 benign samples).
- Files of unknown type are tried as every format without a magic number at offset 0
  (ONNX, HDF5 behind a user block, prefixed zip, protocol 0/1 pickle), and all matches are
  analysed.

### Added

- M7: workflows that publish a GitHub release to PyPI and the documentation to GitHub Pages, and
  [instructions for maintainers](docs/releasing.md) (ADR 0019).
- M7: README with a demo and a new quickstart, a diagram of the MCP scanner, a reviewed threat model, and
  findings mapped to MITRE ATLAS 2026.12.
- M6: [results of the sweep](docs/evaluation.md#research-sweep) of 2,000 models and 308 MCP servers,
  and the milestone report.
- M6: tools for the [research sweep](docs/research-sweep.md) in `sweep/`: `hf_sweep.py` scans the
  pickle files of public models, `mcp_registry_sweep.py` scans public MCP servers, and
  `analysis.ipynb` summarises both without naming an artifact (ADR 0018). They are not part of
  the installed package. New dependency group `sweep`.
- M5: GitHub Action `action/`, which checks the models and MCP configurations of a pull request,
  reports to code scanning and fails above a configured severity (ADR 0017), and the milestone
  report.
- M5: `modelsentry scan-changes` scans the files that differ from a commit.
- M5: the policy file has the keys `fail_on`, `trusted_publishers` and `replace_built_in`.
- M5: `--format sarif` and `--format markdown` for every command that reports findings, and
  `modelsentry bom`, which writes a CycloneDX 1.6 bill of materials of model files (ADR 0016).
  New runtime dependency: `cyclonedx-python-lib`.
- M4: `modelsentry mcp monitor` runs a server in the sandbox under `strace`, calls its tools with
  made-up arguments and reports secrets it opens, connections it attempts, shells it starts and
  files it writes (`MCP-BEH-001`..`004`, ADR 0015). New image `Dockerfile.sandbox`, new test
  server `theft_on_call`, and the milestone report.
- M4: `modelsentry mcp pin` remembers what a server offers, and `modelsentry mcp verify` reports
  what it changed or added since then (`MCP-PIN-001`, `MCP-PIN-002`, ADR 0014).
- M3: MCP test servers with planted behaviour in `corpus/mcp_servers/`, checked in CI, and
  the milestone report.
- M3: `modelsentry mcp check` compares the servers of all given files with each other.
- M3: `modelsentry mcp introspect` starts an MCP server in a locked-down Docker container
  without network and saves its tools, prompts and resources for `mcp check` (ADR 0013). New
  runtime dependencies: `mcp` and `anyio`.
- M3: `modelsentry mcp source` searches the source code of MCP servers with Semgrep for tool
  arguments that reach a shell or a file path, environments sent over the network and code
  built at run time (`MCP-SRC-001`..`004`, ADR 0012).
- M3: `modelsentry mcp audit --online` looks packages up in npm, PyPI and OSV: install
  scripts, known vulnerabilities and malware, missing and very new packages
  (`MCP-PKG-003`..`006`, ADR 0011). New runtime dependency: `httpx2`.
- M3: `modelsentry mcp audit` reports packages that a client configuration runs without a
  fixed version (`MCP-PKG-001`) or whose name looks like a well-known MCP package
  (`MCP-PKG-002`, ADR 0010).
- M3: `modelsentry mcp check` finds hidden instructions, references to secrets, invisible
  text, interference between servers and parameters that collect private data in MCP tool
  definitions (`MCP-DESC-001`..`006`, ADR 0009).
- M3: `modelsentry mcp list` reads the server lists of Claude Desktop, Claude Code, Cursor
  and VS Code configurations without starting anything (ADR 0008).
- M2: Keras analyzer for `.keras` and `.h5`: Lambda bytecode, pickled torch modules,
  dangerous callables, custom objects, references to other files (`MS-KER-001`..`004`).
- M2: GGUF metadata parser and chat template analyzer that works on the Jinja syntax tree
  and never renders (`MS-TPL-001`..`004`), with hashes of 88 published templates.
- M2: ONNX analyzer for external data paths and custom operator domains
  (`MS-ONNX-001`..`002`) and safetensors header validation (`MS-ST-001`..`002`), ADR 0006.
- M2: YARA engine with six built-in rules (`MS-YAR-001`, ADR 0007) and
  `MODELSENTRY_SIGNATURE_WINDOW_BYTES`. New runtime dependencies: `jinja2`, `yara-python`.
- M2: ONNX corpus samples and more Keras techniques (8 malicious, 5 benign).
- M1: `modelsentry scan` finds code execution in raw pickles (protocols 0-5,
  concatenated streams), PyTorch zip and legacy checkpoints, joblib files (plain,
  zlib, gzip, bz2, xz) and NumPy `.npy`/`.npz` without loading them: a symbolic
  pickle opcode machine with memo and `STACK_GLOBAL` simulation, `getattr` /
  `__import__` chain resolution, nested-pickle and joblib-array handling (ADR 0004).
  Table and JSON reports; `--fail-on` exit gate.
- M1: YAML pickle allow/deny policy (`modelsentry/models/policies/pickle.yaml`,
  `--policy`, `MODELSENTRY_PICKLE_POLICY`) with deny-wins semantics across Python 2
  aliases and attribute traversal.
- M1: finding catalogue (`MS-PKL-001`..`006`, `MS-FMT-001`..`003`, `MS-SCAN-001`..`002`),
  `modelsentry rules list | docs` and generated reference pages.
- M1: configurable scan limits (`MODELSENTRY_MAX_*`); reaching one is a high finding.
- M1: `modelsentry evaluate` scores the scanner against the corpus labels (56/56
  in-scope malicious detected, 0/51 benign with high/critical findings) and runs in CI.
- M1: `modelsentry crosscheck` runs picklescan, modelscan and fickling as
  subprocesses and writes an agreement matrix and disagreement report (ADR 0005);
  report published in the docs.
- M1: docs for the scanner (architecture, threat model, usage, configuration,
  evaluation with real Hugging Face checkpoints), ADRs 0004-0005, milestone report.
- M1: runtime dependencies `pyyaml` and `pydantic` (direct), dev dependency `types-pyyaml`.
- M0: project scaffold (`pyproject.toml`, `uv.lock`, Python 3.12, hatchling) with the
  `modelsentry` typer CLI, typed settings (`MODELSENTRY_*`, `.env.example`) and
  text/JSON logging.
- M0: safe, labelled sample corpus generator (`modelsentry corpus build | verify |
  catalogue`) producing 71 defanged malicious and 51 benign artifacts across pickle,
  PyTorch zip, joblib, NumPy, Keras `.keras`/`.h5`, GGUF and safetensors, with
  `labels.csv` and a generated catalogue page.
- M0: quality gates in GitHub Actions and pre-commit: ruff, mypy `--strict`, deptry,
  pytest with branch coverage, bandit, Semgrep (`p/python` plus project rules that ban
  loading or rendering scanned input), pip-audit, gitleaks, `mkdocs build --strict`,
  corpus reproducibility check.
- M0: documentation site (MkDocs Material): architecture, threat model, installation,
  usage, configuration, development, evaluation, ADRs 0001-0003, corpus and payload
  reference, milestone report.
- Project policies: `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`.
