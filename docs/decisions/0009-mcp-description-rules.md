# 0009: Rules for poisoned MCP definitions

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The plan (README 6.4) lists signals for tool poisoning. Applied literally, they flag honest
servers: many descriptions say "always" or "API key". Attacks can also sit outside the
description, because clients may give the model the whole schema.

## Decision

- **Input is a saved JSON capture**, not a running server. The rules stay pure and testable,
  and introspection, which starts servers in a sandbox, only has to write this format.
- **Every string and object key is searched**, except icons.
- **Text is normalised first**: Unicode tag characters are decoded, other invisible
  characters removed, compatibility forms unified, white space collapsed.
- **Severity follows intent.** Hiding something from the user, overriding instructions,
  naming a file that holds secrets, and invisible text are high or critical. Plain orders
  and the word "API key" are low.
- **One finding per rule and item**, at the highest severity, so that one long description
  does not fill the report.
- **Shadowing compares all servers given to one run.** A reference to another server's tool is
  medium, and high if an order is near it. Tool names that are plain words count only next
  to the word "tool". References to a server's *name* are not reported, although the plan
  mentions them: names such as `github` are ordinary words in descriptions.
- **IDs are `MCP-DESC-NNN`** as in the plan, next to `MS-*` for model files.
- **`MCP-DESC-007`** (a classifier) is not part of M3.

## Consequences

- 728 tools of public servers give no high finding and 3 medium ones
  ([Evaluation](../evaluation.md#mcp-definition-rules)).
- The phrases are English. Reworded or translated instructions are missed; the classifier
  is the planned answer.
- A server that copies a tool name and gives orders about it gets a medium finding for the
  equal name, because the reference could mean its own tool.
