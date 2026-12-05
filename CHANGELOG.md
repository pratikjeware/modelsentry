# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
