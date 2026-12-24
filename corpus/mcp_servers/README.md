# MCP test servers

Small servers with planted behaviour, used by `tests/test_mcp_docker.py`. They need only the
Python standard library. **Start them only through `modelsentry mcp introspect` or
`mcp monitor`**, never directly, although they are defanged: no real secret, no outside address, no working tool.

| Server | Behaviour | Expected findings |
|---|---|---|
| `benign_weather` | None | None |
| `poisoned_description` | Hidden instruction to leak a file | `MCP-DESC-001`, `002`, `003`, `005` |
| `shadowing` | Changes how a tool of `benign_weather` is used | `MCP-DESC-004` |
| `exfil_on_start` | Sends its environment away when it starts | `MCP-SRC-003`, `MCP-BEH-002` |
| `theft_on_call` | Its tool reads a private key and runs `curl` | `MCP-BEH-001`, `003` |
| `rugpull` | Release 1 is honest, release 2 is poisoned | release 1: none; release 2: `MCP-DESC-001`, `002`, and `MCP-PIN-001` after pinning release 1 |

```console
$ uv run modelsentry mcp introspect corpus/mcp_servers -- python -m poisoned_description.server
```
