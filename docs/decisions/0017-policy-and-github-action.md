# 0017: Policy file, scanning changes and the GitHub Action

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A pull request that adds a dangerous model or MCP package should fail. Teams need a file with
their own decisions. The author of a pull request may be the attacker.

## Decision

**Policy file**

- **One file for everything**: the pickle policy of ADR 0004 gets the keys `fail_on` and
  `trusted_publishers`.
- **Own lists add to the built-in ones.** Until now a custom policy replaced them, so a file with
  only `fail_on` or one `allow` entry would have switched off most of the detection.
  `replace_built_in: true` gives the old behaviour.
- **Trusted publishers are npm scopes only**, and trust removes only the two rules that doubt who
  the publisher is. Vulnerabilities, install scripts and missing versions are still reported.
  Model files do not say who published them; Hugging Face organisations can follow with the
  download of models in M6.

**Scanning changes**

- **A command of its own**, `scan-changes`, so the logic is tested Python and not workflow code.
- **Models by content, configurations by name.** The attacker chooses the names of models. An MCP
  configuration only works under the name its client looks for.
- **Files of unknown format are left out** unless their name ends like that of a model. YARA rules
  written for models match installation guides (`curl ... | sh`): 11 high findings in the
  documentation of the Hugging Face Hub alone. After this change, four public repositories with
  2,315 files gave no finding.
- **Not checked is not clean.** LFS pointers, missing submodules and configurations that are not
  understood are high findings.

**Action**

- **Composite, installed from its own commit** with the locked dependencies, so the hash in the
  user's workflow fixes ModelSentry and its dependencies.
- **It compares with the first parent of the merge commit** and stops if the checkout is anything
  else. A guess could leave files out.
- **Nothing is configured by the checkout**: uv runs outside it, and `.env` is ignored.
- **Annotations come from workflow commands, not from SARIF.** GitHub shows a code scanning alert
  in a pull request only if its lines are in the diff, and a binary file has none. The demo
  repository showed this: the alerts arrived, but the pull request said "No new alerts".
- **The report is uploaded before the job fails**, so the findings are visible.

## Consequences

- Existing policy files that were copied from the built-in one keep working. Files that relied on
  leaving entries out need `replace_built_in: true`.
- Users must set `fetch-depth: 2`.
- An embedded reverse shell in a file of unknown format is not reported by the action.
- Pull requests can change the policy and the workflow; only a review prevents that.
