"""The scripts of the GitHub Action, run in real repositories with a runner's variables."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "action"
BAD = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."


def git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    done = subprocess.run(
        ["git", *identity, *args], cwd=repo, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


@pytest.fixture
def merge(tmp_path: Path) -> Path:
    """A checkout of a pull request's merge commit; the pull request adds a pickle."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "README.md").write_text("x", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    git(root, "checkout", "-q", "-b", "change")
    (root / "model.pkl").write_bytes(BAD)
    git(root, "add", ".")
    git(root, "commit", "-qm", "change")
    git(root, "checkout", "-q", "main")
    git(root, "merge", "-q", "--no-ff", "-m", "merge", "change")
    return root


def script(
    name: str, repo: Path, event: str = "pull_request", **env: str
) -> subprocess.CompletedProcess[str]:
    """Run a script of the action as a runner would."""
    work = repo.parent / "work"
    binary = work / "venv" / "bin" / "modelsentry"
    if not binary.exists():
        binary.parent.mkdir(parents=True)
        binary.symlink_to(Path(sys.executable).with_name("modelsentry"))
    runner = {
        "PATH": os.environ["PATH"],
        "HOME": str(repo.parent),
        "ACTION_PATH": str(SCRIPTS),
        "WORK": str(work),
        "GITHUB_EVENT_NAME": event,
        "GITHUB_BASE_REF": "main" if event.startswith("pull_request") else "",
        "GITHUB_SHA": git(repo, "rev-parse", "HEAD"),
        "GITHUB_OUTPUT": str(work / "output"),
        "GITHUB_STEP_SUMMARY": str(work / "summary.md"),
    }
    return subprocess.run(
        [str(SCRIPTS / name)],
        cwd=repo,
        env=runner | env,
        check=False,
        capture_output=True,
        text=True,
    )


def outputs(repo: Path) -> dict[str, str]:
    lines = (repo.parent / "work" / "output").read_text("utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def test_pull_requests_are_compared_with_the_target_branch(merge: Path) -> None:
    result = script("base.sh", merge)
    assert result.stdout.strip() == git(merge, "rev-parse", "HEAD^1")


def test_other_events_compare_with_nothing(merge: Path) -> None:
    result = script("base.sh", merge, event="push")
    assert git(merge, "ls-tree", result.stdout.strip()) == ""


@pytest.mark.parametrize(
    ("event", "env", "message"),
    [
        ("pull_request_target", {}, "Use the pull_request event"),
        ("pull_request", {"GITHUB_SHA": "0" * 40}, "Check out the merge commit"),
    ],
)
def test_an_unclear_base_is_an_error(
    merge: Path, event: str, env: dict[str, str], message: str
) -> None:
    result = script("base.sh", merge, event, **env)
    assert result.returncode == 2
    assert result.stdout == ""
    assert message in result.stderr
    assert script("scan.sh", merge, event, **env).returncode == 2


def test_a_checkout_without_history_is_an_error(merge: Path) -> None:
    shallow = merge.parent / "shallow"
    git(merge, "clone", "-q", "--depth", "1", merge.as_uri(), str(shallow))
    result = script("base.sh", shallow)
    assert result.returncode == 2
    assert "fetch-depth: 2" in result.stderr


def test_a_malicious_pickle_is_reported(merge: Path) -> None:
    result = script("scan.sh", merge)
    assert result.returncode == 0, result.stderr
    assert outputs(merge)["exit-code"] == "1"
    report = json.loads(Path(outputs(merge)["sarif-file"]).read_text("utf-8"))
    assert report["runs"][0]["results"][0]["ruleId"] == "MS-PKL-001"
    assert "MS-PKL-001" in (merge.parent / "work" / "summary.md").read_text("utf-8")
    lines = result.stdout.splitlines()
    end = lines.index(f"::{lines[0].removeprefix('::stop-commands::')}::")
    assert not any(line.startswith("::") for line in lines[1:end])
    assert all(line.startswith("::error file=model.pkl,") for line in lines[end + 1 :])
    assert len(lines[end + 1 :]) == 2


def test_a_clean_change_passes(merge: Path) -> None:
    assert script("scan.sh", merge, INPUT_BASE="HEAD").returncode == 0
    assert outputs(merge)["exit-code"] == "0"


def test_inputs_reach_the_command(merge: Path) -> None:
    (merge.parent / "p.yaml").write_text("version: 1\nfail_on: never\n", encoding="utf-8")
    broken = script("scan.sh", merge, INPUT_POLICY="../p.yaml")
    assert (broken.returncode, "could not run" in broken.stdout) == (2, True)
    assert script("scan.sh", merge, INPUT_FAIL_ON="none").returncode == 2
    assert not (merge.parent / "work" / "output").exists()


def metadata() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load((ROOT / "action.yml").read_text("utf-8"))
    return loaded


def test_the_marketplace_accepts_the_metadata() -> None:
    # One metadata file, in the root, with a short description (ADR 0019).
    tracked = git(ROOT, "ls-files", "*action.yml", "*action.yaml").splitlines()
    assert tracked == ["action.yml"]
    action = metadata()
    assert len(action["description"]) < 125
    assert set(action["branding"]) == {"icon", "color"}


def test_the_scan_step_finds_its_scripts() -> None:
    scan = next(step for step in metadata()["runs"]["steps"] if step.get("id") == "scan")
    folder = scan["env"]["ACTION_PATH"].replace("${{ github.action_path }}", str(ROOT))
    assert Path(folder) == SCRIPTS
    assert (SCRIPTS / "scan.sh").is_file()


def test_every_action_is_pinned_and_no_input_is_pasted_into_a_script() -> None:
    steps = metadata()["runs"]["steps"]
    for step in steps:
        if "uses" in step:
            assert len(step["uses"].partition("@")[2]) == 40
        assert "${{" not in step.get("run", "")
