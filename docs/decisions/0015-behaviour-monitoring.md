# 0015: Watching what a running server does

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A server with honest definitions can still read keys or send data away. The plan asks for a
container with `strace`, bait files and a driver that calls every tool.

## Decision

- **The sandbox of ADR 0013**, plus a home directory in memory, bait files mounted read-only,
  and the container itself as DNS server. Nothing answers there, but programs send their
  question, so the recording shows the host name and not only a failed connection.
- **The DNS settings of this machine stay out**, also for `mcp introspect`. Docker copies the DNS
  servers and search domains into the container otherwise, where the server can read them.
- **`strace`, not Falco.** It needs no rights on the host and works in the locked-down container.
- **An image of our own**, `Dockerfile.sandbox`. Base images are pinned by digest. `strace` 7.1
  is compiled from its release archive, pinned by SHA-256, because Debian removes old package
  versions and a pinned one would stop building. The user builds the image; the command never
  builds or pulls.
- **The recording goes to stderr**, which leaves the container at once. The server could change
  a file inside. It can add lines to stderr, but only to its own disadvantage. `strace` is
  process 1, which other processes of the container cannot kill (tested).
- **`strace -xx`** prints every string in hexadecimal, so a file name cannot imitate the rest of
  a line. **Attempts count**, because the sandbox makes most actions fail.
- **Two runs**: one only starts the server and lists the tools, one also calls them. Network
  access and shells are high in the first and medium in the second, where a user may have asked
  for them. Assigning actions to single tools would need one run per tool.
- **Simple made-up arguments** instead of `hypothesis-jsonschema`: one fixed set per tool is
  repeatable and enough to see what a tool does. Every top-level parameter is filled in.
- **An incomplete observation fails** (exit 1): a crash before all tools were called, the time
  limit of a run, a missing or cut-off recording, or a process started with `CLONE_UNTRACED`,
  which `strace` cannot follow. A single tool that fails or hangs is a warning.

## Consequences

- Tools that need the network, a key or existing data stop early, so their later actions stay
  unseen.
- A server can notice `strace` or the sandbox, or wait until after the run.
- Renaming, linking and deleting files is not reported, nor is reading other private files.
- Building the image takes about a minute and needs access to Docker Hub and GitHub.
