# 0013: Asking MCP servers in a Docker sandbox

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Only a running server shows its tool definitions, and starting it runs untrusted code. The
plan asks for a hardened Docker container and the official MCP SDK.

## Decision

- **Docker only.** Without Docker the command fails. There is no way to start a server
  directly on the host.
- **The options of README 6.5**, and also no swap, one CPU, a 64 MB `/tmp` that cannot run
  programs, and no log file: Docker would otherwise store all output on the host's disk.
- **No network, also not for installing.** `npx -y package` cannot work. The user puts the
  server and its dependencies into a directory, which is mounted read-only.
- **No environment variables are passed on**, because they often hold secrets.
- **Images are never pulled by the command**, so that a scan does not download anything. The
  default is `python:3.12-slim`, pinned by digest.
- **MCP SDK** (`mcp` 2.4.1) for the protocol, with two parts replaced. Its transport reads
  lines of any length, so ours stops after 16 MiB. Its models drop unknown fields, so the raw
  answers are kept: an attack can sit in any field.
- **No tool is called.** That belongs to the behavioural checks of M4.
- **The result is a capture file** for `modelsentry mcp check`, so it can be stored, compared
  and checked again without running the server.
- **No `mcp_poisoning.yar`.** The plan lists YARA rules for definitions. The description
  rules (ADR 0009) see the text without invisible characters, which YARA cannot do.

## Consequences

- A container shares the kernel with the host. It is weaker than a virtual machine; run
  servers that are known to be malicious in one.
- A server that needs the network or a real key at startup cannot be asked.
- A server can notice the sandbox and behave well in it.
- Integration tests need Docker. They are marked `docker`, are left out of a plain `pytest`
  and run in a CI job of their own.
