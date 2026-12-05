"""ModelSentry: supply-chain security scanner for AI model artifacts and MCP servers.

The package is organised by concern (see ``docs/architecture.md``). Milestone M0 ships
the safe, labelled sample corpus generator in :mod:`modelsentry.corpus`; scanners
arrive in later milestones.
"""

from importlib.metadata import version

__version__ = version("modelsentry")

__all__ = ["__version__"]
