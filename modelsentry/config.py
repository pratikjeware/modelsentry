"""Typed runtime settings loaded from environment variables or a local ``.env`` file.

Every setting has a safe default, so ModelSentry runs with no configuration at all.
Secrets (none are needed in M0) must only ever come from the environment, never from
code or committed files. See ``docs/configuration.md`` for the full reference.
"""

from enum import StrEnum
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from modelsentry.models.limits import GIB, MIB, ScanLimits

PYTHON_IMAGE = (  # python:3.12-slim on 2026-12-23
    "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
)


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
        pickle_policy: Policy file of the project (YAML); ``None`` uses the
            built-in policy.
        max_stream_bytes: Bytes read from any single stream (bounds decompression bombs).
        max_opcodes: Pickle opcodes, GGUF metadata values or ONNX protobuf fields
            analysed per stream.
        max_members: Zip or tar members, or HDF5 objects, inspected per file.
        max_streams: Concatenated pickle streams analysed per file.
        max_depth: Nesting depth of containers and embedded pickles.
        signature_window_bytes: Leading bytes of each stream matched against YARA rules.
        picklescan_command: Command prefix used to run picklescan in ``crosscheck``.
        modelscan_command: Command prefix used to run modelscan in ``crosscheck``.
        fickling_command: Command prefix used to run fickling in ``crosscheck``.
        crosscheck_timeout: Seconds each external tool may run per file.
        semgrep_command: Command prefix used to run Semgrep in ``mcp source``.
        semgrep_timeout: Seconds Semgrep may run per server.
        sandbox_image: Docker image ``mcp introspect`` starts servers in.
        introspect_timeout: Seconds a server has to answer all of ``mcp introspect``.
        monitor_image: Docker image of ``mcp monitor``, with ``strace``.
        monitor_timeout: Seconds for each of the two runs of ``mcp monitor``.
        tool_timeout: Seconds ``mcp monitor`` waits for the answer of one tool.
        pin_store: Database of ``mcp pin`` and ``mcp verify``.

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
    pickle_policy: Path | None = None
    max_stream_bytes: int = Field(default=4 * GIB, gt=0)
    max_opcodes: int = Field(default=10_000_000, gt=0)
    max_members: int = Field(default=10_000, gt=0)
    max_streams: int = Field(default=64, gt=0)
    max_depth: int = Field(default=4, gt=0)
    signature_window_bytes: int = Field(default=32 * MIB, gt=0)
    picklescan_command: list[str] = Field(default_factory=lambda: ["picklescan"], min_length=1)
    modelscan_command: list[str] = Field(default_factory=lambda: ["modelscan"], min_length=1)
    fickling_command: list[str] = Field(default_factory=lambda: ["fickling"], min_length=1)
    crosscheck_timeout: float = Field(default=120.0, gt=0)
    semgrep_command: list[str] = Field(default_factory=lambda: ["semgrep"], min_length=1)
    semgrep_timeout: float = Field(default=600.0, gt=0)
    sandbox_image: str = PYTHON_IMAGE
    introspect_timeout: float = Field(default=60.0, gt=0)
    monitor_image: str = "modelsentry-sandbox"
    monitor_timeout: float = Field(default=300.0, gt=0)
    tool_timeout: float = Field(default=10.0, gt=0)
    pin_store: Path = Field(default_factory=lambda: Path.home() / ".modelsentry" / "pins.db")

    def scan_limits(self) -> ScanLimits:
        """The resource limits these settings describe.

        Example:
            >>> Settings(max_depth=2).scan_limits().max_depth
            2
        """
        return ScanLimits(
            max_stream_bytes=self.max_stream_bytes,
            max_opcodes=self.max_opcodes,
            max_members=self.max_members,
            max_streams=self.max_streams,
            max_depth=self.max_depth,
            signature_window_bytes=self.signature_window_bytes,
        )

    def tool_commands(self) -> dict[str, list[str]]:
        """Command prefix for each cross-check tool."""
        return {
            "picklescan": self.picklescan_command,
            "modelscan": self.modelscan_command,
            "fickling": self.fickling_command,
        }


class EnvironmentSettings(Settings):
    """Settings from environment variables only.

    For checkouts of somebody else's change: a ``.env`` file there is theirs and could switch
    off the check.
    """

    model_config = SettingsConfigDict(env_file=None)
