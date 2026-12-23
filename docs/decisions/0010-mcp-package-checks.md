# 0010: Offline checks of MCP packages

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Most configured servers are packages started by `npx` or `uvx`. The plan (README 6.6) asks
for checks of versions, names, install scripts and known vulnerabilities. Some need the
registry, others do not.

## Decision

- **Offline checks come first and are the default** of `modelsentry mcp audit`. Registry
  lookups tell a third party which servers someone uses, so they will be opt-in.
- **Runner arguments are read with a table of options that take a value**, checked against
  npm 10.9.9, uv 0.11.32 and pipx 1.22.0. Shell text is split into simple commands, not
  interpreted.
- **Only an exact version or a full commit hash counts as fixed.** A missing version is
  medium: it is a real risk, but also what most setup instructions show.
- **Lookalikes are measured by edit distance** (adjacent swaps count once) on names without
  separators, against a shipped list of 179 npm and 39 PyPI names. Names with fewer than four
  letters besides "mcp" and "server" must be equal: `ast-mcp-server` and `axe-mcp-server`
  are unrelated. This removed seven of ten findings on 2,150 real names.

## Consequences

- An unknown runner option that takes a value can hide the package. The table has to follow
  new runner versions.
- Packages started by variables, command substitution or a local script are not seen, nor
  are container images.
- The npm part of the list follows download counts, which can be inflated. A listed package
  is never reported as a lookalike.
- Combosquatting (`playwright-mcp-official`) is not detected.
