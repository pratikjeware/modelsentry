"""Exceptions raised by the model analyzers.

Problems *inside* a scanned file (corrupt streams, limits reached) are not
exceptions: they become findings, so one bad file never hides the results for the
others. These exceptions cover configuration errors and internal signalling.
"""

from modelsentry.errors import ModelSentryError


class AnalyzerError(ModelSentryError):
    """An analyzer could not be configured or run."""


class PolicyError(AnalyzerError):
    """A pickle policy file is missing, unreadable or does not follow the schema."""


class SignatureError(AnalyzerError):
    """A YARA rule does not compile or lacks the required metadata."""


class LimitExceededError(AnalyzerError):
    """A resource limit was reached while reading a stream (becomes MS-SCAN-001)."""


class StreamReadError(AnalyzerError):
    """An inner stream (zip member, decompressed data) is corrupt (becomes MS-FMT-003)."""


class ExternalToolError(AnalyzerError):
    """An external cross-check tool produced output that could not be interpreted."""


class ProvenanceError(ModelSentryError):
    """A model file cannot be read to describe it in a bill of materials."""
