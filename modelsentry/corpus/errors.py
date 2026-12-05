"""Exceptions raised while generating or verifying the sample corpus."""

from modelsentry.errors import ModelSentryError


class CorpusError(ModelSentryError):
    """A corpus artifact could not be built, written or verified."""


class PickleAssemblyError(CorpusError):
    """A pickle opcode cannot be expressed in the requested protocol."""


class CorpusVerificationError(CorpusError):
    """A generated corpus on disk does not match its ``labels.csv``."""
