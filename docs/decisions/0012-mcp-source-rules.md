# 0012: Searching MCP server source code with Semgrep

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

A server's code shows dangers its tool definitions do not: tool arguments that reach a
shell, or an environment that is sent away. The plan names Semgrep and Bandit.

## Decision

- **Semgrep is an external program** (tested with 1.188.0), as the comparison scanners are
  in ADR 0005. A missing or failing Semgrep is an error, never an empty result.
- **Bandit is left out.** The Python rules here follow data from the tool argument to the
  call. Bandit reports the calls alone, so it would mostly add noise.
- **The rules ship inside the package** (`modelsentry/mcp/semgrep/`), like the YARA rules
  (ADR 0007), and not in `rules/semgrep/`, which holds rules for this repository.
- **The scanned project cannot hide code.** `nosemgrep` comments, `.gitignore` and
  `.semgrepignore` are ignored, and `node_modules` and tests are searched.
- **Gaps are visible.** `MS-SCAN-001` is high for a source file that was too large or timed
  out. It is low if only some lines could not be parsed, because that also happens with
  harmless code newer than Semgrep's grammar.
- **Severity:** `eval` on a tool argument is high (`MCP-SRC-001`). Other run-time code is
  medium (`MCP-SRC-004`), because template engines in dependencies need it.

## Consequences

- Data is followed within one function only. A tool that calls a helper which runs the
  command is not found.
- Only JavaScript, TypeScript and Python files with a usual extension are searched. A script
  without an extension is neither searched nor reported.
- `--x-ignore-semgrepignore-files` is an experimental option. If another Semgrep version
  lacks it, the command fails visibly.
