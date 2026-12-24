# 0018: Tools for the research sweep

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

M6 scans thousands of public models and hundreds of public MCP servers. That needs many
downloads and lets untrusted packages near this machine. Some findings must not become public
before the publisher has had time to react.

## Decision

- **A directory of its own**, `sweep/`, that is not part of the installed package. Its dependencies
  are in the group `sweep`. All quality gates apply to it as well.
- **Listing and scanning are separate commands.** The sample is fixed before anything is
  downloaded, and it can be looked at first.
- **One SQLite database** holds the sample and the results. Every artifact is saved when it is
  done, so a stopped sweep continues. Artifacts that failed because of a service are tried again.
  After ten failures in a row the sweep stops, because then the service is the problem.
- **Random samples by hash.** The artifacts with the smallest SHA-256 of seed and name are chosen.
  The choice is repeatable and does not depend on the order of the listing.
- **`huggingface_hub` for the Hub**, as Hugging Face recommends: it waits as long as the rate limit
  says. Its Xet downloads are switched off, because they keep a cache outside the temporary
  directory.
- **npm and pip run in a container** with network access that sees one empty directory. npm gets
  `--ignore-scripts` and pip `--only-binary=:all:`, so no code of a package runs while there is a
  network. The server is then started in the sandbox of ADR 0013, without a network.
- **Only npm and PyPI packages with an exact version.** Remote servers are never contacted: they
  belong to somebody, and nobody asked for the traffic. Container images would run with their own
  layers and entry points; they are counted, not scanned.
- **No tool is called.** `mcp monitor` would add minutes per server.
- **The analysis names no artifact.** Flagged ones get a number, and only the local database knows
  the name. `sweep/data/` is ignored by git, and the notebook is committed without output (tested).
- **Charts are written as SVG by a few lines of our own** instead of matplotlib. Its dependency
  Pillow has a known vulnerability without a fixed release (CVE-2026-137940), which our dependency
  audit rightly refuses, and bars are all that is needed.
- **Nothing is reported automatically.** A finding is a result of static rules. A person checks it
  and decides about a report to Hugging Face, npm or a maintainer.

## Consequences

- Files above the size limit are not scanned. For PyTorch files, reading only the pickle inside
  the archive over HTTP ranges would close most of this gap.
- Servers that need a key, a network or a build step do not start. Their definitions stay unknown.
- npm and pip may contact any address that a dependency names, from inside the container.
- The disk space of an installation is limited only by its time limit of five minutes.
- One artifact is scanned at a time. An MCP server takes about 12 seconds.
