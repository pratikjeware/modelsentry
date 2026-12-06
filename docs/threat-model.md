# Threat model

Scope: ModelSentry as of M1 (corpus generator, model scanner, CLI and CI) plus the assumptions every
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

## Attack surface

| Surface | Entry point | Controls |
|---|---|---|
| `corpus verify` input | `labels.csv`, files under `--dir` | Size caps, column validation, path containment, symlink refusal, all problems reported (`build.py`). |
| `corpus build` output dir | `--out` | Refuses non-empty directories without `--force`; never deletes files; paths are constants checked to stay inside the directory. |
| Corpus contents | Generated malicious samples | Defanged payloads only; generator never loads/executes; files not committed; CI test proves no canary file appears and only `127.0.0.1:9` URLs exist. |
| Dependencies | `uv.lock`, GitHub Actions | Locked versions, `pip-audit` in CI, actions pinned to commit SHAs, gitleaks binary checksum-verified. |
| `scan` input (M1) | Any file or directory a user points at: hostile pickles, archives, compressed streams | Never loaded or unpickled (AST test + Semgrep); `pickletools.genops` decoding only; per-stream byte cap applied after decompression (decompression bombs); caps on opcodes, archive members, concatenated streams and nesting depth, each reported as a **high** finding rather than silently truncated; symlinks are never followed; corrupt containers become findings, not crashes. |
| Policy file (M1) | `--policy`, `MODELSENTRY_PICKLE_POLICY` | `yaml.safe_load` only, 1 MiB cap, strict schema; deny wins over allow, so a policy cannot accidentally allow a denied global through another spelling. |
| External scanners (M1) | `crosscheck` | Separate processes, argv list without a shell, timeout, temporary output directory; commands come from typed settings; versions pinned through `uvx`; not part of CI. |
| Source code | PRs | ruff, mypy strict, bandit, Semgrep `p/python` + project rules, gitleaks, tests (A.4). |

## STRIDE

| Threat | Example | Mitigation |
|---|---|---|
| **S**poofing | A tampered corpus file posing as a labelled sample | SHA-256 and size checked against `labels.csv` by `verify`. |
| **T**ampering | Edited `labels.csv` pointing outside the corpus (`../`) | Path validation and containment checks; symlinks refused. |
| **R**epudiation | Unclear which corpus version produced a metric | Builds are byte-reproducible per Python minor version; `labels.csv` hashes pin each artifact. |
| **I**nformation disclosure | Real secrets or endpoints in samples | Canary values only; gitleaks in CI and pre-commit; URL test. |
| **D**enial of service | Huge `labels.csv` or artifact; a zip/gzip bomb or a billion-opcode pickle given to `scan` | 1 MiB / 16 MiB caps before reading; `ScanLimits` on bytes, opcodes, members, streams and depth, each surfaced as `MS-SCAN-001`. |
| **S**poofing (M1) | A malicious pickle hiding its import: `STACK_GLOBAL` with memoised strings, `getattr(__import__('os'), 'system')`, a Python 2 alias, `posixpath` + `os.system` | Symbolic stack and memo, dynamic import resolution, every alias and traversal spelling checked against the deny list; non-constant imports are high (`MS-PKL-003`). |
| **T**ampering (M1) | Payload hidden in a place a naive walker skips: nested pickle bytes, joblib array data, a second concatenated stream, an `.npy` member | Embedded pickles scanned recursively; joblib arrays skipped only by their computed size; all streams scanned; every container member considered. |
| **E**levation of privilege | Executing a sample via `pickle.load`, `torch.load`, template render | Banned by AST test and Semgrep rules; malicious samples are defanged anyway. |

## MITRE ATLAS mapping

The corpus simulates **AML.T0010 AI Supply Chain Compromise**, sub-technique
**AML.T0010.003 Model**, leading to **AML.T0011 User Execution**, sub-technique
**AML.T0011.000 Unsafe AI Artifacts**. IDs and names were checked on 2026-12-05
against `dist/ATLAS.yaml` in [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)
(that file is marked deprecated upstream, so re-check against the current data
release when the finding catalogue is written in M7).

## Residual risks (M1)

- **Allow-listed gadgets.** A global on the allow list that can be abused (for
  example a class whose `__setstate__` does more than its name suggests) is not
  flagged. The allow list is kept to plain data types and well-known
  reconstruction helpers for this reason.
- **Unknown classes are medium, not high.** Custom classes (scikit-learn estimators,
  user models) are reported as `MS-PKL-002` without failing the default gate
  (`--fail-on high`). Use `--fail-on medium` for strict environments.
- **Formats not yet analysed** (Keras, GGUF, safetensors, ONNX) appear as
  informational findings until M2; LZ4-compressed joblib is reported but not
  decompressed.
- **Bugs in the standard library parsers** we rely on (`zipfile`, `tarfile`,
  `gzip`, `pickletools`) are inherited; they are only ever used to read, never to
  extract to disk.

## Out of scope

- Backdoored weights / data poisoning (non-goal in the plan).
- MCP servers and the Docker sandbox (M3/M4).
- Protecting against a malicious maintainer with write access to `main`.
