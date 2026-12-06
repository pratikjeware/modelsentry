# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Corpus builds are byte-identical regardless of `PYTHONHASHSEED`: the benign "sets"
  sample (`BEN-PKL-019`, `BEN-PKL-020`) no longer pickles a set of strings, whose order
  follows the per-process string hash. A test guards against string sets in benign data.

### Added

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
