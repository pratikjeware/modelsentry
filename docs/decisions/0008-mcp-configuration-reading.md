# 0008: Reading MCP client configurations

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

M3 starts from the servers a user has configured. Claude Desktop, Claude Code, Cursor and
VS Code store them as JSON, but under different keys and with different tolerance for
malformed input. A scanner that reads a file more strictly than the client misses servers
that the client starts.

Formats were checked on 2026-12-23 against:

| Client | File | Where the servers are | Source |
|---|---|---|---|
| Claude Desktop | `claude_desktop_config.json` | `mcpServers` | [modelcontextprotocol.io](https://modelcontextprotocol.io/docs/develop/connect-local-servers) |
| Claude Code | `.mcp.json`, `~/.claude.json` | `mcpServers`, `projects.<path>.mcpServers` | [Claude Code docs](https://code.claude.com/docs/en/mcp) |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` | `mcpServers`; the examples have no `type` | [Cursor docs](https://cursor.com/docs/mcp), which redirected to docs.grok.com on that day |
| VS Code | `.vscode/mcp.json`, `.mcp.json` | `servers`; `mcpServers` or no wrapper in `.mcp.json` | [VS Code docs](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) and source at commit `002aecd5` |

## Decision

- **Location in the document decides, not the file name.** All known places are read in
  every file, including server entries at the top level. A file that uses two of them
  shows all its servers.
- **Comments and trailing commas are accepted**, as in VS Code. Two linear regular
  expressions blank them out before the standard `json` module parses the text. No JSON5
  dependency is needed. A client that wants strict JSON rejects such a file anyway.
- **A malformed entry is a problem, not an exception.** VS Code skips it and starts the
  others, so ModelSentry lists the others, logs the problem and exits with code 1.
- **An entry without `type`** is `stdio` if it has a `command` and `http` otherwise.
  Cursor works this way. Claude Code refuses a `url` without a `type`; listing the server
  is the safe reading.
- **`headersHelper` is kept**, because Claude Code runs it as a command even though the
  server is remote.
- **Variables are not expanded** and values of `env` and `headers` are never printed:
  both would put secrets into reports. Arguments and URLs are printed, because they say
  what runs.
- **MCP commands form their own group, `modelsentry mcp`.** `scan` promises that nothing
  is ever executed. Later parts of M3 start servers in a sandbox, which must be a
  separate, explicit command.

## Consequences

- Over-reporting is possible: a server at the top level of a Claude Desktop file is
  listed although that client ignores it.
- Not read: servers inside VS Code `settings.json` and `.code-workspace` files, TOML
  configurations of other clients, and fields that no check uses yet (`cwd`, `envFile`).
- A secret passed as an argument or inside a URL is shown by `modelsentry mcp list`.
