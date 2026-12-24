# Threat model

Scope: ModelSentry as prepared for 1.0.0: the model scanner, the MCP commands, the GitHub Action, the sample
corpus, the research sweep and the release process. Last reviewed on 2026-12-24 (M7).

## Assets

| Asset | Why it matters |
|---|---|
| Developer and CI hosts | Running a malicious artifact would compromise them. |
| Integrity of the corpus and its labels | Wrong labels silently corrupt every recall/FPR number. |
| Integrity of ModelSentry's own supply chain | A compromised dependency or action would subvert a security tool. |
| Users' trust in results | False "clean" verdicts are worse than no scanner. |

## Actors

- **Malicious artifact author**: publishes poisoned models or MCP servers (simulated
  by the corpus and by `corpus/mcp_servers/`).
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
| `scan` input (M1) | Any file or directory a user points at: hostile pickles, archives, compressed streams | Never loaded or unpickled (AST test + Semgrep); `pickletools.genops` decoding only; per-stream byte cap applied after decompression (decompression bombs); caps on opcodes, archive members, concatenated streams and nesting depth, each reported as a **high** finding rather than silently truncated; symlinks are never followed; corrupt containers become findings, not crashes; zip members are analysed despite a wrong checksum, and are a **high** finding if they cannot be opened. |
| `scan` input (M2) | Keras zips and HDF5, GGUF, ONNX, safetensors files | Own parsers read as streams and never allocate from an untrusted length (ADR 0006); chat templates are parsed, never rendered; ONNX external data files and HDF5 external links are reported, never opened; HDF5 datasets are not read; size, depth and count limits as above; corrupted copies of every sample are part of the test suite. |
| YARA rules (M2) | Any scanned byte | Built-in rules only, `include` disabled, warnings are errors, bounded window, 30 s timeout reported as a high finding (ADR 0007). |
| Reports (M5) | Text from scanned files that ends up in SARIF, Markdown or CycloneDX | Links are defused in SARIF messages; Markdown quotes file text in code spans, where it cannot add links, images or HTML; paths are percent-encoded; the model card is read up to 1 MiB with `yaml.safe_load` and never through a symbolic link. |
| GitHub Action (M5) | A pull request whose author wants it to pass | Models are recognised by content; `.env` and uv settings of the checkout are not used; git is told to report submodules even if `.gitmodules` says otherwise; links are not followed; what could not be checked is a high finding; an unclear base commit is an error; log lines cannot become runner commands; inputs reach the scripts as environment variables only; other actions are pinned by commit. |
| Policy file (M1, M5) | `--policy`, `MODELSENTRY_PICKLE_POLICY` | `yaml.safe_load` only, 1 MiB cap, strict schema; own lists add to the built-in ones; deny wins over allow, so a policy cannot accidentally allow a denied global through another spelling. |
| External scanners (M1) | `crosscheck` | Separate processes, argv list without a shell, timeout, temporary output directory; commands come from typed settings; versions pinned through `uvx`; not part of CI. |
| Research sweep (M6) | Public models and MCP packages, and the answers of the Hub and the registries | Models are scanned like any file and deleted. Packages are installed in a container that sees one empty directory, without running their code, and only with an exact version, so that a listing cannot smuggle in a URL or an option. Links that lead out of the installation are not followed. Servers start in the sandbox without a network. Results stay in a local file (ADR 0018). |
| Release (M7) | A package on PyPI that did not come from `main`, or somebody else's package under a name we document | Only a published GitHub release starts the upload; the commit must be in `main` and the tag must match the version; PyPI trusts the workflow, so there is no token; the job that builds cannot upload; no installation from PyPI is documented before the package exists (ADR 0019). |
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
| **S**poofing (M2) | A file that is valid in two formats, or a template that assembles `__globals__` from pieces | Every format a file of unknown type matches is analysed; constant strings in templates are folded, undeterminable attribute names are reported. |
| **I**nformation disclosure (M2) | A model that makes the loader read other files: ONNX external data, HDF5 external links, a Keras vocabulary path | `MS-ONNX-001`, `MS-KER-004`. |
| **E**levation of privilege | Executing a sample via `pickle.load`, `torch.load`, template render | Banned by AST test and Semgrep rules; malicious samples are defanged anyway. |

## MITRE ATLAS mapping

IDs and names were checked on 2026-12-24 against content version 2026.12 of
[mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data).

| Technique | What ModelSentry looks for | Findings |
|---|---|---|
| **AML.T0010.003** Supply Chain Compromise: Model Repository | Dangerous models before they are loaded | `MS-*` |
| **AML.T0011.000** User Execution: Unsafe AI Artifacts | Code that runs when a model is loaded | `MS-PKL-*`, `MS-KER-*`, `MS-TPL-*` |
| **AML.T0010.005** Supply Chain Compromise: AI Agent Tool | Dangerous MCP servers before they are connected | `MCP-*` |
| **AML.T0011.001** User Execution: Malicious Package | Look-alike names, install scripts, known malware | `MCP-PKG-002`, `MCP-PKG-003`, `MCP-PKG-004` |
| **AML.T0110** AI Agent Tool Poisoning | Hidden instructions and interference between servers | `MCP-DESC-001` to `005` |
| **AML.T0109** AI Supply Chain Rug Pull | Definitions that change after approval | `MCP-PIN-001`, `MCP-PIN-002` |

## Residual risks

- **Allow-listed gadgets.** A global on the allow list that can be abused (for
  example a class whose `__setstate__` does more than its name suggests) is not
  flagged. The allow list is kept to plain data types and well-known
  reconstruction helpers for this reason.
- **Unknown classes are medium, not high.** Custom classes (scikit-learn estimators,
  user models) are reported as `MS-PKL-002` without failing the default gate
  (`--fail-on high`). Use `--fail-on medium` for strict environments.
- **Native parsers in our process.** HDF5 is read by `h5py` and signatures by
  `yara-python`. A memory-safety bug in either could be triggered by a hostile file.
  Scan untrusted models in a container or VM if that matters to you.
- **Not analysed:** TensorFlow SavedModel (`MS-FMT-001`); LZ4-compressed joblib is
  reported but not decompressed; inside a compressed stream only pickles are analysed.
- **A pull request can change the workflow and the policy file** that check it. Require a review
  for both, for example with a `CODEOWNERS` file.
- **GGUF tensor tables are not validated**, only metadata and templates.
- **ONNX symlinks.** An external data path that stays inside the model directory but
  is a symbolic link leading out of it (CVE-2026-34447) is not detected.
- **Chat template wording is not judged.** A template that inserts hidden instructions
  into a prompt, without touching Python internals, is at most an unknown template
  (`MS-TPL-004`, info).
- **Template obfuscation** through loops or string formatting is not folded; it is only
  caught by the medium `MS-TPL-002` finding for undeterminable names.
- **Bugs in the standard library parsers** we rely on (`zipfile`, `tarfile`,
  `gzip`, `pickletools`) are inherited; they are only ever used to read, never to
  extract to disk.

## Out of scope

- Backdoored weights / data poisoning (non-goal in the plan).
- **MCP client configurations** are read as bounded JSON, without starting a server,
  expanding variables or printing the values of environment variables and headers.
- **Starting MCP servers** (`mcp introspect` and `mcp monitor` only) happens in a Docker container without
  network, write access, rights or environment variables, and with limits on memory,
  processes, time and output (ADR 0013). A flaw in the kernel or in Docker could still let a
  server escape. `mcp monitor` also calls the tools and records system calls. The recorder is
  process 1 of the container, which the server cannot kill, and what is recorded leaves the
  container at once. A server can still behave well because it notices the sandbox, waits
  longer than the run lasts, or needs an argument that is not guessed (ADR 0015).
- **Pins** (`mcp pin`, `mcp verify`) are a plain file of the user. A server that runs outside
  the sandbox with the user's rights can change it, and `verify` then sees no difference
  (ADR 0014).
- **Registry lookups** (`mcp audit --online` only) tell npm, PyPI and OSV the names and
  versions of the configured packages. Private package names are sent too. Answers are
  bounded and treated as untrusted; no package is downloaded.
- **Source code** (`mcp source`) is parsed by Semgrep, never run. Semgrep handles hostile
  input with the rights of the user. Data that passes through a helper function, and scripts
  without a file extension, are not followed (ADR 0012).
- **Reworded poisoning.** The definition rules look for known phrases in English. An
  instruction in other words or another language is not found.
- Protecting against a malicious maintainer with write access to `main`.
