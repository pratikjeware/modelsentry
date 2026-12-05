"""Tests for logging setup and typed settings."""

import json
import logging
import sys
from pathlib import Path

import pytest

from modelsentry.config import LogLevel, Settings
from modelsentry.log import JsonFormatter, configure_logging


def test_json_formatter_includes_extras_and_exceptions() -> None:
    try:
        int("not a number")
    except ValueError:
        exc_info = sys.exc_info()
    record = logging.makeLogRecord(
        {
            "name": "modelsentry.test",
            "levelno": logging.ERROR,
            "levelname": "ERROR",
            "msg": "failed %s",
            "args": ("x",),
            "exc_info": exc_info,
            "sample_id": "MAL-PKL-001",
        }
    )
    payload = json.loads(JsonFormatter().format(record))
    assert payload["message"] == "failed x"
    assert payload["level"] == "ERROR"
    assert payload["logger"] == "modelsentry.test"
    assert payload["sample_id"] == "MAL-PKL-001"
    assert "invalid literal for int()" in payload["exception"]


def test_configure_logging_is_idempotent() -> None:
    configure_logging(LogLevel.WARNING, json_output=False)
    configure_logging(LogLevel.DEBUG, json_output=True)
    logger = logging.getLogger("modelsentry")
    assert len(logger.handlers) == 1
    assert isinstance(logger.handlers[0].formatter, JsonFormatter)
    assert logger.level == logging.DEBUG


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # No stray .env file.
    for name in ("MODELSENTRY_LOG_LEVEL", "MODELSENTRY_LOG_JSON", "MODELSENTRY_CORPUS_DIR"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings()
    assert settings.log_level is LogLevel.INFO
    assert settings.log_json is False
    assert settings.corpus_dir == Path("corpus/generated")


def test_settings_from_env_and_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("MODELSENTRY_LOG_JSON=true\n", encoding="utf-8")
    monkeypatch.setenv("MODELSENTRY_LOG_LEVEL", "ERROR")
    settings = Settings()
    assert settings.log_level is LogLevel.ERROR
    assert settings.log_json is True


def test_settings_reject_invalid_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_LOG_LEVEL", "LOUD")
    with pytest.raises(ValueError, match="log_level"):
        Settings()
