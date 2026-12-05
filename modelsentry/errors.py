"""Base exception hierarchy shared by every ModelSentry module.

Each module defines its own subclasses so callers can catch failures at the right
granularity, while the CLI can catch :class:`ModelSentryError` to turn any expected
failure into a clean, non-zero exit with an actionable message.
"""


class ModelSentryError(Exception):
    """Root of all expected ModelSentry failures."""
