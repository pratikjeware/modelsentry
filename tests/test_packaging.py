"""What the package is called and what it installs (ADR 0020)."""

import tomllib
from importlib.metadata import distribution
from pathlib import Path

import modelsentry

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_the_version_is_that_of_this_package_and_not_of_its_namesake() -> None:
    assert PROJECT["name"] == "modelsentry-scanner"
    assert modelsentry.__version__ == PROJECT["version"]


def test_both_commands_start_the_same_program() -> None:
    commands = {
        entry.name: entry.value for entry in distribution("modelsentry-scanner").entry_points
    }
    assert set(commands) == {"modelsentry", "modelsentry-scanner"}
    assert len(set(commands.values())) == 1


def test_the_changelog_describes_this_version() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{PROJECT['version']}] - " in changelog


def test_the_pypi_page_has_no_plan_and_no_relative_links() -> None:
    page = distribution("modelsentry-scanner").metadata.json["description"]
    assert isinstance(page, str)
    assert "## Quickstart" in page
    assert "# Project plan" not in page
    assert "](docs/" not in page
    assert "](#" not in page
