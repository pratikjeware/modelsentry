"""Exceptions raised by the MCP analyzers."""

from modelsentry.errors import ModelSentryError


class McpConfigError(ModelSentryError):
    """An MCP client configuration file cannot be read or is not one."""


class CaptureError(ModelSentryError):
    """A file with captured server definitions cannot be read or is not one."""


class RegistryError(ModelSentryError):
    """A package registry or the OSV database gave no usable answer."""


class SourceScanError(ModelSentryError):
    """Semgrep could not be run or gave no usable report."""


class SandboxError(ModelSentryError):
    """The Docker sandbox could not be started or cleaned up."""


class IntrospectionError(ModelSentryError):
    """A server did not start or did not answer as an MCP server."""


class PinError(ModelSentryError):
    """The pin database cannot be used, or servers cannot be pinned."""
