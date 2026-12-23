# 0007: YARA rules as a second opinion

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The plan asks for a YARA engine with an initial ruleset, tested in CI, and calls YARA
"a fast first pass" with the opcode walker as source of truth. Open questions were
where rules live, how much of a file they see, how matches are reported, and how to
keep them from flagging harmless files such as tokenizer vocabularies, which contain
words like `subprocess`.

## Decision

- **`yara-python`** (4.5.4 checked), as planned.
- **Rules ship inside the package**, in `modelsentry/yara/rules/*.yar`, not in the
  top-level `rules/yara/` the plan showed. An installed wheel must contain them, and one
  location avoids a copy step. The plan's layout was updated.
- **YARA adds findings; it never replaces or silences an analyzer.** Each match is one
  `MS-YAR-001` at the severity in the rule's metadata.
- **Rules match whole constructs, not words**: a complete pickle import, a complete
  `/dev/tcp/host/port` path. The example rule in the plan (`"subprocess"` and `"Popen"`
  anywhere) would flag vocabularies and was not used as written.
- **The first 32 MiB** of each file, pickle, array or configuration member of an archive,
  and decompressed stream are
  matched (`MODELSENTRY_SIGNATURE_WINDOW_BYTES`). Code sits in pickles, configurations and
  metadata at the front of these formats; matching gigabytes of weights would break the
  scan-time target. Data beyond the window is not reported as a limit, because the
  analyzers still cover the entire stream.
- **Strict compilation.** Warnings are errors, `include` is disabled, and a rule without
  `description` or a valid `severity` does not load. Matching has a 30 second timeout,
  reported as `MS-SCAN-001` (high).

## Consequences

- Malicious samples often carry two findings, one from the analyzer and one from YARA.
  They are kept apart on purpose: agreement is evidence, disagreement is a bug report.
- A shell command hidden beyond 32 MiB in tensor data is not seen. Loaders never
  execute tensor data, so this is accepted.
- Custom rule directories are not supported yet; the engine already accepts any set of
  sources, so a CLI option can follow when it is needed.
