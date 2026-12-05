"""Tests for the typer command-line interface."""

import json
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from modelsentry import __version__
from modelsentry.cli import _settings, app
from modelsentry.corpus.build import LABELS_FILE, catalogue_markdown
from modelsentry.corpus.catalogue import all_samples

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"modelsentry {__version__}"


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "corpus" in result.output
    assert result.exit_code == 2


def test_build_and_verify(tmp_path: Path) -> None:
    out = tmp_path / "corpus"
    result = runner.invoke(app, ["corpus", "build", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "Built" in result.output
    assert (out / LABELS_FILE).is_file()
    result = runner.invoke(app, ["corpus", "verify", "--dir", str(out)])
    assert result.exit_code == 0, result.output
    assert "verified" in result.output


def test_build_refuses_non_empty_dir_with_exit_code_1(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x", encoding="utf-8")
    result = runner.invoke(app, ["corpus", "build", "--out", str(tmp_path)])
    assert result.exit_code == 1


def test_verify_failure_exit_code_and_json_log(tmp_path: Path) -> None:
    result = runner.invoke(app, ["--log-json", "corpus", "verify", "--dir", str(tmp_path)])
    assert result.exit_code == 1
    record = json.loads(result.stderr.strip().splitlines()[-1])
    assert record["level"] == "ERROR"
    assert "corpus build" in record["message"]


def test_settings_from_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "from-env"
    monkeypatch.setenv("MODELSENTRY_CORPUS_DIR", str(out))
    result = runner.invoke(app, ["--log-level", "DEBUG", "--no-log-json", "corpus", "build"])
    assert result.exit_code == 0, result.output
    assert (out / LABELS_FILE).is_file()
    assert "DEBUG modelsentry.corpus.build: wrote sample" in result.stderr
    assert runner.invoke(app, ["corpus", "verify"]).exit_code == 0


def test_catalogue_stdout_and_file(tmp_path: Path) -> None:
    expected = catalogue_markdown(all_samples())
    result = runner.invoke(app, ["corpus", "catalogue"])
    assert result.exit_code == 0
    assert result.stdout == expected
    target = tmp_path / "corpus.md"
    assert runner.invoke(app, ["corpus", "catalogue", "--output", str(target)]).exit_code == 0
    assert target.read_text(encoding="utf-8") == expected


@pytest.mark.parametrize("command", ["build", "verify", "catalogue"])
def test_every_command_has_help_with_example(command: str) -> None:
    result = runner.invoke(app, ["corpus", command, "--help"])
    assert result.exit_code == 0
    assert "Usage example: modelsentry corpus" in result.output


def test_settings_guard_rejects_uninitialised_context() -> None:
    context = typer.Context(typer.main.get_command(app), obj=None)
    with pytest.raises(TypeError, match="settings were not initialised"):
        _settings(context)
