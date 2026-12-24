# 0014: Pinning what a server offers

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A server can change its tools after the user has approved them. The plan asks for
`modelsentry pin <config>` and `modelsentry verify <config>` with hashes in SQLite.

## Decision

- **Captures are pinned, not configurations.** A configuration says how to start a server, and
  most start with `npx` or `uvx`, which need the network. The sandbox has none (ADR 0013), so
  the definitions come from `mcp introspect`. The commands are `modelsentry mcp pin` and
  `modelsentry mcp verify`, next to the other `mcp` commands.
- **The definitions are stored, not only their hashes**, so that a finding can name the fields
  that changed. They are compared as JSON with sorted keys: the order of fields and tools does
  not matter, every other difference does, also in fields the specification does not know.
- **A changed definition is high** (`MCP-PIN-001`). **A new one is medium** (`MCP-PIN-002`),
  because new tools are a normal part of updates; `mcp check` judges their text.
- **Instructions are always compared.** If a server had none and now has some, that is a
  change, not an addition, because they reach the model without any tool being called.
- **A repeated tool name is a change**, so a second definition cannot hide behind the first.
- **Resources are not pinned.** They list data, such as files, and change in normal use.
- **SQLite as planned**, in `~/.modelsentry/pins.db`, one pin per server name.
- **A server without a pin fails `verify`**, because it was not compared.

## Consequences

- Someone has to capture the server again after each update. Servers cannot be checked from
  the configuration alone.
- A server that shows its new tools only outside the sandbox, or only after some time, is not
  noticed.
- The database is not protected against programs that run with the user's rights.
- Two servers with the same name share one pin; `mcp introspect --name` tells them apart.
