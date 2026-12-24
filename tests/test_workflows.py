"""The workflows use fixed actions, and nothing is published by accident (ADR 0019)."""

from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.yml"))


def load(name: str) -> dict[Any, Any]:
    path = next(path for path in WORKFLOWS if path.name == name)
    loaded: dict[Any, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_every_action_is_pinned_by_commit(path: Path) -> None:
    for job in load(path.name)["jobs"].values():
        for step in job["steps"]:
            action = step.get("uses", "./")
            assert action == "./" or len(action.partition("@")[2]) == 40, action


def test_only_a_published_release_uploads_to_pypi() -> None:
    release = load("release.yml")
    # YAML 1.1 reads the key `on` as true.
    assert release[True] == {"release": {"types": ["published"]}}
    uploading = [
        (path.name, name)
        for path in WORKFLOWS
        for name, job in load(path.name)["jobs"].items()
        if any("pypi-publish" in step.get("uses", "") for step in job["steps"])
    ]
    assert uploading == [("release.yml", "publish")]


def test_only_the_publishing_job_can_identify_itself_to_pypi() -> None:
    release = load("release.yml")
    assert release["permissions"] == {"contents": "read"}
    assert "permissions" not in release["jobs"]["build"]
    publish = release["jobs"]["publish"]
    assert publish["permissions"] == {"id-token": "write"}
    assert publish["environment"] == "pypi"
    assert publish["needs"] == "build"
