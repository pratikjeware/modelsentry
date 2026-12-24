# 0020: The name on PyPI

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`modelsentry` on PyPI belongs to another project, which watches models in production. It was
published in May 2026 and has the same command and the same Python package.

## Decision

- **The distribution is called `modelsentry-scanner`.** The project, the repository, the command and the
  Python package keep the name `modelsentry`.
- **A second command, `modelsentry-scanner`**, does the same, so that `uvx modelsentry-scanner` works.
- **The PyPI page is the README without the plan**, with links to the files of the released version.
  `hatch-fancy-pypi-readme` does this while the package is built.

## Consequences

- Both projects cannot be used in the same environment. `uv tool install` and `uvx` keep them apart.
- People may install the wrong package. The README and the installation page warn about it.
