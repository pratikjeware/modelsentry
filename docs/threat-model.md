# Threat model

Scope: ModelSentry as of M0 (corpus generator, CLI and CI) plus the assumptions every
later milestone inherits. The model is revisited at each milestone.

## Assets

| Asset | Why it matters |
|---|---|
| Developer and CI hosts | Running a malicious artifact would compromise them. |
| Integrity of the corpus and its labels | Wrong labels silently corrupt every recall/FPR number. |
| Integrity of ModelSentry's own supply chain | A compromised dependency or action would subvert a security tool. |
| Users' trust in results | False "clean" verdicts are worse than no scanner. |

## Actors

- **Malicious artifact author**: publishes poisoned models or MCP servers (in scope
  from M1; simulated by the corpus now).
- **Malicious contributor / compromised dependency**: tries to slip executable
  samples, secrets or a weakened gate into the repository.
- **Curious user** running the CLI on hostile directories (e.g. a tampered corpus).

## Attack surface (M0)

| Surface | Entry point | Controls |
|---|---|---|
| `corpus verify` input | `labels.csv`, files under `--dir` | Size caps, column validation, path containment, symlink refusal, all problems reported (`build.py`). |
| `corpus build` output dir | `--out` | Refuses non-empty directories without `--force`; never deletes files; paths are constants checked to stay inside the directory. |
| Corpus contents | Generated malicious samples | Defanged payloads only; generator never loads/executes; files not committed; CI test proves no canary file appears and only `127.0.0.1:9` URLs exist. |
| Dependencies | `uv.lock`, GitHub Actions | Locked versions, `pip-audit` in CI, actions pinned to commit SHAs, gitleaks binary checksum-verified. |
| Source code | PRs | ruff, mypy strict, bandit, Semgrep `p/python` + project rules, gitleaks, tests (A.4). |

## STRIDE

| Threat | Example | Mitigation |
|---|---|---|
| **S**poofing | A tampered corpus file posing as a labelled sample | SHA-256 and size checked against `labels.csv` by `verify`. |
| **T**ampering | Edited `labels.csv` pointing outside the corpus (`../`) | Path validation and containment checks; symlinks refused. |
| **R**epudiation | Unclear which corpus version produced a metric | Builds are byte-reproducible per Python minor version; `labels.csv` hashes pin each artifact. |
| **I**nformation disclosure | Real secrets or endpoints in samples | Canary values only; gitleaks in CI and pre-commit; URL test. |
| **D**enial of service | Huge `labels.csv` or artifact | 1 MiB / 16 MiB caps before reading. |
| **E**levation of privilege | Executing a sample via `pickle.load`, `torch.load`, template render | Banned by AST test and Semgrep rules; malicious samples are defanged anyway. |

## MITRE ATLAS mapping

The corpus simulates **AML.T0010 AI Supply Chain Compromise**, sub-technique
**AML.T0010.003 Model**, leading to **AML.T0011 User Execution**, sub-technique
**AML.T0011.000 Unsafe AI Artifacts**. IDs and names were checked on 2026-12-05
against `dist/ATLAS.yaml` in [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)
(that file is marked deprecated upstream, so re-check against the current data
release when the finding catalogue is written in M7).

## Out of scope (M0)

- Detecting anything (scanners start in M1).
- Backdoored weights / data poisoning (non-goal in the plan).
- MCP servers and the Docker sandbox (M3/M4).
- Protecting against a malicious maintainer with write access to `main`.
