# 0019: Releasing 1.0.0

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The plan ends with version 1.0.0 on PyPI and the action in the GitHub Marketplace. Some parts of
the plan were never built, and a security tool must not be easy to replace on its way to the user.

## Decision

- **Publishing a GitHub release is the only trigger.** A tag or a merge publishes nothing. The
  workflow stops if the commit is not in `main` or the tag does not match the version.
- **PyPI trusts the workflow** (trusted publishing), so there is no token to steal. Only the job that
  uploads may identify itself to PyPI; the job that builds the package may not.
- **The metadata of the action moves to the root**, `action.yml`, because the Marketplace lists
  nothing else. Its scripts stay in `action/`. Workflows now say `uses: pratikjeware/modelsentry@...`
  instead of `pratikjeware/modelsentry/action@...`.
- **No installation from PyPI is documented before the package exists.** Somebody else could register
  a name that our documentation already tells people to install.
- **The documentation goes to GitHub Pages with each release**, so it describes the released version.

## What 1.0.0 leaves out

These parts of the plan are not in 1.0.0. The plan in the README says so where it mentions them.

| Part of the plan | Instead |
|---|---|
| Targets such as `hf://org/model`, `npm:` and `pypi:` | Download the file first. `mcp audit --online` looks packages up by name |
| `modelsentry scan ~/.claude.json` | `modelsentry mcp audit ~/.claude.json` |
| Risk score (section 6.7) | The severity of the worst finding |
| `MCP-DESC-007`, a classifier for descriptions | The rules `MCP-DESC-001` to `006` |
| TensorFlow SavedModel | Reported as not analysed (`MS-FMT-001`) |

## Consequences

- Workflows that use `modelsentry/action@main` stop working when this is merged and have to change the
  path. Those that name a commit keep working. There was no release before, so no version is affected.
- The first release needs settings on PyPI and GitHub that only the owner can make
  ([Releasing](../releasing.md)).
- A version on PyPI cannot be replaced, only withdrawn. A mistake needs a new version.
