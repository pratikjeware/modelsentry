# 0002: Generated, defanged corpus built from code

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

M0 requires a labelled corpus of at least 40 malicious and 40 benign artifacts. The
plan (section 5) sketches `corpus/generate_malicious.py` as a standalone script and
AGENTS.md A.6 forbids committing real malware or executing samples on the host.
Committing binary malicious samples would also be opaque to review, and GitHub or
antivirus tooling may flag or quarantine them.

## Decision

1. **Generate, don't commit.** All artifacts are built by `modelsentry corpus build`
   into `corpus/generated/` (git-ignored). The repository holds only reviewed source.
2. **Generator lives in the package** (`modelsentry/corpus/`) instead of a loose script,
   so it is covered by mypy strict, ruff, coverage and the safety-gate tests. This
   replaces `corpus/generate_malicious.py` from the plan; the README layout is updated.
3. **Byte-level construction.** Malicious pickles are assembled opcode by opcode
   (`pickle_asm.py`) rather than produced with `pickle.dumps` of objects with a
   malicious `__reduce__`. This gives exact control over obfuscations (memo
   indirection, `STACK_GLOBAL`), platform-independent bytes (`pickle.dumps(os.system)`
   would emit `posix` or `nt` depending on the host) and never imports the dangerous
   callables. Benign pickles do use `pickle.dumps` on built-in data, because that is how
   legitimate files are produced.
4. **Defanged payloads only**: `touch modelsentry_canary` (relative path), printing
   `modelsentry-canary`, or `127.0.0.1:9`; see [Defanged payloads](../reference/payloads.md).
5. **Deterministic output.** Fixed zip timestamps, gzip `mtime=0`, fixed compile
   filename for Keras bytecode. Builds are byte-identical per Python minor version
   (CI builds twice and diffs).
6. **Validation in tests without execution.** Tests replay pickles through a recording
   `pickle.Unpickler` subclass whose `find_class` returns inert recorders for every
   non-allowlisted global (the "Restricting Globals" pattern from the `pickle` docs).
   It only ever sees pickles this repository generated; the production package may
   not use `Unpickler` at all (AST test + Semgrep).

## Consequences

- Anyone can rebuild and audit the exact corpus; hashes in `labels.csv` pin it.
- Changing a builder changes hashes; IDs stay stable because samples are only appended.
- Keras samples embed Python-version-specific `marshal` output, so cross-version
  byte reproducibility is not guaranteed for those three files.
- If real-world malicious samples are ever needed, they must be handled only inside
  the M4 sandbox and recorded by hash, never committed (plan section 9).
