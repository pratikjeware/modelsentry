"""Scanning the changes of a git repository, with real repositories."""

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from modelsentry.changes import ChangesError, changed_files, scan_changes
from modelsentry.cli import app
from modelsentry.findings import ScanResult
from modelsentry.models.external import ProcessOutput
from modelsentry.models.scanner import Scanner

BAD = b"\x80\x02cos\nsystem\nX\x01\x00\x00\x00x\x85R."
UNKNOWN = b"\x80\x02cmylib\nModel\n."
CONFIG = {"mcpServers": {"files": {"command": "npx", "args": ["-y", "chrome-devtool-mcp@1.0.0"]}}}
LFS = "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 12345\n".format("a" * 64)


def git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *identity, *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository with one commit, which is also the working directory."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "old.pkl").write_bytes(BAD)
    (root / "gone.txt").write_text("x", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    monkeypatch.chdir(root)
    return root


def commit(repo: Path) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "change")


def run(*args: str, base: str = "HEAD^1") -> Result:
    return CliRunner().invoke(app, ["scan-changes", base, *args])


def scan(*paths: str) -> tuple[list[ScanResult], int]:
    return scan_changes([Path(path) for path in paths], Scanner())


def test_only_changes_are_scanned(repo: Path) -> None:
    (repo / "notes.md").write_text("hello", encoding="utf-8")
    (repo / "gone.txt").unlink()
    commit(repo)
    assert changed_files("HEAD^1") == [Path("notes.md")]
    result = run()
    assert result.exit_code == 0, result.output
    assert "checked 0 file(s), 1 other file(s) changed" in result.stderr


def test_a_malicious_model_is_found_whatever_its_name(repo: Path, tmp_path: Path) -> None:
    (repo / "docs").mkdir()
    (repo / "docs" / "read me.txt").write_bytes(BAD)
    commit(repo)
    sarif, summary = tmp_path / "r.sarif", tmp_path / "s.md"
    summary.write_text("before\n", encoding="utf-8")
    result = run("--sarif", str(sarif), "--summary", str(summary))
    assert result.exit_code == 1
    (first, *_) = json.loads(sarif.read_text("utf-8"))["runs"][0]["results"]
    place = first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert (first["ruleId"], place) == ("MS-PKL-001", "docs/read%20me.txt")
    text = summary.read_text("utf-8")
    assert text.startswith("before\n")
    assert "MS-PKL-001" in text


def test_commands_in_documentation_are_not_models(repo: Path) -> None:
    text = "Install it:\n\ncurl -LsSf https://example.com/install.sh | sh\n"
    for name in ("INSTALL.md", "weights.bin"):
        (repo / name).write_text(text, encoding="utf-8")
    results, others = scan("INSTALL.md", "weights.bin")
    assert [r.path for r in results] == ["weights.bin"]
    assert others == 1


def test_a_renamed_model_is_scanned_again(repo: Path) -> None:
    (repo / "old.pkl").rename(repo / "new.pkl")
    commit(repo)
    assert changed_files("HEAD^1") == [Path("new.pkl")]


def test_file_names_that_are_not_utf8(repo: Path) -> None:
    name = os.fsdecode(b"\xff\n.pkl")
    try:
        (repo / name).write_bytes(BAD)
    except OSError:
        pytest.skip("this file system accepts UTF-8 names only")
    commit(repo)
    assert run("--sarif", "r.sarif", "--summary", "s.md").exit_code == 1
    assert "%FF%0A.pkl" in (repo / "r.sarif").read_text("utf-8")


def test_links_are_not_followed(repo: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.pkl"
    outside.write_bytes(BAD)
    (repo / "link.pkl").symlink_to(outside)
    commit(repo)
    assert changed_files("HEAD^1") == []


def test_mcp_configurations_are_audited(repo: Path) -> None:
    (repo / ".cursor").mkdir()
    (repo / ".cursor" / "MCP.json").write_text(json.dumps(CONFIG), encoding="utf-8")
    commit(repo)
    ((result,), others) = scan_changes(changed_files("HEAD^1"), Scanner())
    assert others == 0
    assert result.artifact_format == "mcp-config"
    assert [f.rule_id for f in result.findings] == ["MCP-PKG-002"]


@pytest.mark.parametrize(
    "text", ["{", '{"mcpServers": {"a": {"command": 3}}}'], ids=["file", "entry"]
)
def test_a_configuration_that_is_not_understood_fails(repo: Path, text: str) -> None:
    (repo / "mcp.json").write_text(text, encoding="utf-8")
    ((result,), _) = scan("mcp.json")
    (finding,) = result.findings
    assert (finding.rule_id, finding.severity) == ("MS-SCAN-002", "high")


def test_a_pickle_named_like_a_configuration_is_both(repo: Path) -> None:
    (repo / "mcp.json").write_bytes(BAD)
    results, _ = scan("mcp.json")
    assert [r.artifact_format for r in results] == ["pickle", "mcp-config"]


def test_a_submodule_that_is_not_checked_out_fails(repo: Path) -> None:
    git(repo, "clone", "-q", ".", "nested")
    commit(repo)
    assert changed_files("HEAD^1") == [Path("nested")]
    results, _ = scan("nested")
    assert "nested/old.pkl" in [r.path for r in results]
    (repo / "empty").mkdir()
    ((result,), _) = scan("empty")
    assert result.findings[0].severity == "high"


def test_lfs_pointers_are_not_clean(repo: Path) -> None:
    (repo / "model.pt").write_text(LFS, encoding="utf-8")
    ((result,), _) = scan("model.pt")
    assert (result.artifact_format, result.findings[0].severity) == ("git-lfs-pointer", "high")
    # A longer file with the same start is no pointer.
    (repo / "long.txt").write_text(LFS + "x" * 1024, encoding="utf-8")
    assert scan("long.txt") == ([], 1)


def test_the_policy_decides_what_fails(repo: Path) -> None:
    (repo / "model.pkl").write_bytes(UNKNOWN)
    server = {"command": "npx", "args": ["@modelcontextprotocl/server-filesystem@1.0.0"]}
    (repo / "mcp.json").write_text(json.dumps({"mcpServers": {"a": server}}), encoding="utf-8")
    commit(repo)

    def codes(text: str) -> tuple[int, str]:
        policy = repo.parent / "policy.yaml"
        policy.write_text(f"version: 1\n{text}", encoding="utf-8")
        result = CliRunner().invoke(app, ["--policy", str(policy), "scan-changes", "HEAD^1"])
        return result.exit_code, result.output

    trust = "trusted_publishers: {npm: ['@modelcontextprotocl']}\n"
    assert "MCP-PKG-002" in codes("")[1]
    assert codes("")[0] == 1
    assert "MCP-PKG-002" not in codes(trust)[1]
    assert codes(trust)[0] == 0
    assert codes(trust + "fail_on: medium\n")[0] == 1
    allow = "allow: [{module: mylib, names: [Model]}]\n"
    assert codes(trust + "fail_on: medium\n" + allow)[0] == 0
    assert codes("fail_on: never\n")[0] == 2


def test_an_env_file_in_the_change_is_ignored(repo: Path) -> None:
    (repo / "policy.yaml").write_text(
        "version: 1\nreplace_built_in: true\nfail_on: critical\n", encoding="utf-8"
    )
    (repo / ".env").write_text("MODELSENTRY_PICKLE_POLICY=policy.yaml\n", encoding="utf-8")
    (repo / "model.pkl").write_bytes(b"\x80\x02cwebbrowser\nopen\nX\x01\x00\x00\x00x\x85R.")
    commit(repo)
    assert CliRunner().invoke(app, ["scan", "model.pkl"]).exit_code == 0
    assert run().exit_code == 1


def test_an_unknown_commit_is_an_error(repo: Path) -> None:
    assert (repo / "old.pkl").exists()
    result = run(base="no-such-branch")
    assert result.exit_code == 2
    assert "git cannot compare with no-such-branch" in result.output
    assert run("--", base="--output=x").exit_code == 2
    assert not (repo / "x").exists()


@pytest.mark.parametrize(
    "error", [FileNotFoundError("git"), subprocess.TimeoutExpired("git", 1)], ids=str
)
def test_git_that_does_not_run_is_an_error(error: Exception) -> None:
    def runner(*_: object) -> ProcessOutput:
        raise error

    with pytest.raises(ChangesError, match="cannot run git"):
        changed_files("HEAD", runner)
