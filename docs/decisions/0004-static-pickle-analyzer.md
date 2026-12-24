# 0004: Static pickle analyzer

- **Status:** Accepted; [0017](0017-policy-and-github-action.md) changes how a custom policy combines
  with the built-in one
- **Date:** 2026-12-06

## Context

M1 must find code execution in pickle, PyTorch (zip and legacy), joblib and NumPy
artifacts with 100% recall on the corpus' malicious samples and no high or critical
finding on any benign one. The plan (README section 6.1) asks for an opcode walker
with `STACK_GLOBAL` simulation and memo tracking, YAML allow/deny lists and
unknown-import handling. AGENTS.md forbids loading scanned input in any way.

Facts checked while designing (CPython 3.12 `Lib/pickle.py`, `Lib/pickletools.py`,
`Lib/_compat_pickle.py`; joblib 1.5 `numpy_pickle.py`; PyTorch `serialization.py`):

- `pickletools.genops` decodes opcodes and their arguments without executing
  anything, and documents each opcode's stack effect.
- From protocol 4 on, `find_class` resolves dotted names attribute by attribute, so
  `posixpath` + `os.system` reaches `os.system`; protocols below 3 map Python 2 names
  through `_compat_pickle` (`__builtin__` becomes `builtins`).
- joblib writes the raw bytes of each NumPy array straight into the file after a
  `NumpyArrayWrapper` `BUILD` (preceded by one padding byte when the wrapper records
  an alignment), and object arrays as a nested pickle. A plain opcode walker
  therefore misreads every real joblib file.
- Legacy (pre-1.6) torch files are several pickles back to back followed by raw
  storage bytes; even older ones are tar archives.

## Decision

1. **Symbolic stack machine over `genops`.** `modelsentry/models/pickle_scan.py`
   tracks a symbolic stack and memo with a few value types (constants, global
   references, module references, tuples, dicts, instances). Opcodes that matter for
   imports and calls (`GLOBAL`, `INST`, `STACK_GLOBAL`, memo, tuple, dict, `REDUCE`,
   `NEWOBJ(_EX)`, `OBJ`, `BUILD`, `EXT*`) have handlers; every other opcode is
   applied generically from its documented stack effect, so the machine never needs
   a per-opcode table to stay correct.
2. **Dynamic imports are followed.** A call to `builtins.getattr` on a known global,
   or to `__import__` / `importlib.import_module` with a constant name, yields a new
   import record (`via=`), so `getattr(__import__('os'), 'system')` is classified as
   `os.system`. Arguments that are themselves pickles (`pickle.loads(b"...")`) are
   scanned recursively up to a depth limit.
3. **Policy in YAML, deny wins.** `modelsentry/models/policies/pickle.yaml` lists
   denied and allowed globals. Each global is checked under every spelling pickle
   could resolve it to (compat alias, plus every intermediate attribute of a dotted
   name). Any deny match gives MS-PKL-001 at the entry's severity (critical by
   default); otherwise an allow match is silent; anything else is MS-PKL-002
   (medium). In `deny`, `names: "*"` also covers submodules; in `allow` it covers
   that exact module only, so allowing `collections` never allows a deeper module.
   Users replace the policy with `--policy` / `MODELSENTRY_PICKLE_POLICY`.
4. **Fail closed on anything we cannot reason about.** A global whose module or name
   is not a constant is MS-PKL-003 (high); extension-registry opcodes are MS-PKL-005
   (high); a malformed stream is MS-PKL-006; hitting any resource limit
   (`ScanLimits`) is MS-SCAN-001 at **high**, so a file cannot pass by being large
   or deeply nested.
5. **Containers are opened, never loaded.** zip (`.pkl`/`.pickle`/`.npy` members), tar,
   gzip, zlib (streamed with a bounded decompressor), bz2 and xz are unwrapped with
   the standard library; LZ4 is reported (MS-FMT-002). Concatenated pickles are
   scanned until the stream stops looking like a pickle. Format is decided by magic
   bytes; an unknown file is probed as a protocol 0/1 pickle, and a file that passes
   the zlib header check but fails to decompress falls back to the pickle probe (a
   protocol 0 pickle starting with `(S` is a valid zlib header).
6. **joblib arrays are skipped by size.** After a `NumpyArrayWrapper` `BUILD`, the
   machine computes the array's byte length from the dtype and shape recorded in the
   wrapper's state, skips the optional padding byte and the data, then continues.
   Object arrays are scanned as nested pickles.
7. **PyYAML `safe_load`** parses the policy (1 MiB cap, strict schema validation).

## Consequences

- Detection covers every in-scope corpus sample (56/56) with no high/critical
  finding on the 51 benign samples or the real Hugging Face checkpoints listed in
  the M1 report; the detection core has 100% line and branch coverage.
- Classes outside the allowlist (scikit-learn estimators, custom model classes)
  produce medium MS-PKL-002 findings. That is deliberate: they can run code via
  `__setstate__`/`__reduce__` in their own package, and teams can allow them in a
  custom policy.
- A joblib array with a structured (record) dtype cannot be sized from the wrapper
  alone; the stream then becomes MS-PKL-006 (medium), never clean.
- The generic stack effects come from `pickletools`; a future protocol with new
  opcodes would surface as MS-PKL-006 until handled, which fails safe.
