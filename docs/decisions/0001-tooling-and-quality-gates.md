# 0001: Tooling and quality gates

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

AGENTS.md (A.3, A.4) requires Python 3.12 with `uv`, `typer`, strict typing, ruff,
security scanners, docs built strictly, and the same gates locally and in CI from M0.
Several concrete choices were left open.

## Decision

| Concern | Choice (version checked 2026-12-05) | Notes |
|---|---|---|
| Build backend | `hatchling` | Supports the flat `modelsentry/` layout in the plan without a `src/` move. |
| Python range | `>=3.12,<3.13` | The plan targets 3.12; Keras corpus bytes depend on the minor version (ADR 0002). |
| Lint/format | ruff 0.17.6, Google docstrings, C90 <= 10, max 50 statements | Rule families listed in `pyproject.toml`; tests may use `assert` and magic numbers (pytest idiom). |
| Types | mypy 2.4.1 `--strict` on package and tests | `gguf` and `h5py` ship no type information, so `ignore_missing_imports` is set for those two modules only. |
| Tests | pytest 9.2, pytest-cov 7.1 (branch coverage, >= 85%), doctests | |
| Dependency hygiene | deptry 0.25.1, pip-audit 2.10.1 (`--strict`) | pip-audit audits the hash-pinned export of `uv.lock`, so CI checks exactly what is locked. |
| Code security | bandit 1.9.4 (`-ll`), Semgrep 1.188.0 `p/python` + project rules | Semgrep gate fails on `ERROR` severity, matching "0 high findings" in A.4. |
| Secrets | gitleaks 8.30.1 | CI downloads the release and verifies its SHA-256. |
| Docs | MkDocs 1.6.1 + Material 9.8.2, `strict: true` plus link/anchor validation | Material announced end of life on 2027-05-05 (successor: Zensical); revisit before then with a new ADR. |
| CI | GitHub Actions; `actions/checkout` v7.0.1 and `astral-sh/setup-uv` v10.4.2 pinned by commit SHA | Least-privilege `contents: read`, `persist-credentials: false`. |
| CLI output | `rich` tables on stdout, logs on stderr | |
| Licence | Apache-2.0 | Permissive with an explicit patent grant; common for security tooling. |

Semgrep `p/python` audit rules at `WARNING`/`INFO` severity are reviewed in each
milestone report rather than gating CI. In M0 they flag the deliberate
`pickle.dumps` (benign corpus), `marshal.dumps` (Keras Lambda sample) and `csv`
writer (labels file); none involves loading untrusted data.

## Consequences

- Contributors need only `uv`; everything else is pinned in `uv.lock` or fetched at a
  pinned version.
- `p/python` requires network access to `semgrep.dev`; offline runs can use a local
  checkout of `semgrep/semgrep-rules` (`--config <checkout>/python`).
- Moving to a `src/` layout or another backend later is cheap but needs a new ADR.
