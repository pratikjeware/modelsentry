"""Typed runtime settings loaded from environment variables or a local ``.env`` file.

Every setting has a safe default, so ModelSentry runs with no configuration at all.
Secrets (none are needed in M0) must only ever come from the environment, never from
code or committed files. See ``docs/configuration.md`` for the full reference.
"""

from enum import StrEnum
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class LogLevel(StrEnum):
    """Log levels accepted by ``MODELSENTRY_LOG_LEVEL`` and ``--log-level``."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class Settings(BaseSettings):
    """ModelSentry settings.

    Attributes:
        log_level: Minimum level of log records that are emitted.
        log_json: Emit one JSON object per log line instead of human-readable text.
        corpus_dir: Directory the sample corpus is generated into and verified from.

    Example:
        >>> Settings(log_level=LogLevel.DEBUG).log_level
        <LogLevel.DEBUG: 'DEBUG'>
    """

    model_config = SettingsConfigDict(
        env_prefix="MODELSENTRY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    log_level: LogLevel = LogLevel.INFO
    log_json: bool = False
    corpus_dir: Path = Path("corpus/generated")
