"""ModelSentry: supply-chain security scanner for AI model artifacts and MCP servers.

The package is organised by concern (see ``docs/architecture.md``): :mod:`modelsentry.models`
scans model files without loading them, :mod:`modelsentry.mcp` checks MCP servers,
:mod:`modelsentry.report` writes the results, and :mod:`modelsentry.corpus` generates the
defanged samples that the scanner is measured against.
"""

from importlib.metadata import version

__version__ = version("modelsentry-scanner")

__all__ = ["__version__"]
