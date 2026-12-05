"""Logging setup with an optional structured JSON output mode.

Diagnostics always go through :mod:`logging` (never ``print``) so they can be
filtered, redirected and, with ``--log-json``, ingested by log pipelines. Logs are
written to stderr so they never mix with command output on stdout.
"""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import override

from modelsentry.config import LogLevel

# Attributes present on every LogRecord; anything else was passed via ``extra=``
# and is emitted as a structured field.
_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """Format each record as a single-line JSON object.

    Fields passed through ``extra=`` are included as top-level keys, which keeps
    events machine-readable without string parsing.
    """

    @override
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, sort_keys=True)


def configure_logging(level: LogLevel, *, json_output: bool) -> None:
    """Configure the ``modelsentry`` logger hierarchy.

    Args:
        level: Minimum level to emit.
        json_output: Use :class:`JsonFormatter` instead of plain text.

    Example:
        >>> configure_logging(LogLevel.WARNING, json_output=True)
    """
    handler = logging.StreamHandler(sys.stderr)
    if json_output:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("modelsentry")
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(level.value)
    logger.propagate = False
