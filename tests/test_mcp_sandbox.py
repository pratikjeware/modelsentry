"""Tests for the Docker command line. ``test_mcp_docker.py`` starts real containers."""

from collections.abc import Sequence
from pathlib import Path

import pytest

from modelsentry.mcp.errors import SandboxError
from modelsentry.mcp.sandbox import HARDENING, sandboxed
from modelsentry.models.external import ProcessOutput, Runner

OK = ProcessOutput(0, "", "")


def recorder(calls: list[list[str]], **answers: ProcessOutput) -> Runner:
    def run(argv: Sequence[str], _timeout: float) -> ProcessOutput:
        calls.append(list(argv))
        return answers.get(argv[1], OK)

    return run


def test_command_line(tmp_path: Path) -> None:
    source = tmp_path / 'a,"b'
    source.mkdir()
    calls: list[list[str]] = []
    with sandboxed(source, ["node", "x.js", "--rm"], "img", recorder(calls)) as argv:
        (name,) = [part.removeprefix("--name=") for part in argv if part.startswith("--name=")]
    split = argv.index("--")
    assert argv[:3] == ["docker", "run", "--rm"]
    assert set(HARDENING) <= set(argv[:split])
    assert argv[split:] == ["--", "img", "x.js", "--rm"]
    assert "--entrypoint=node" in argv[:split]
    quoted = str(source.resolve()).replace('"', '""')
    assert f'--mount=type=bind,"source={quoted}",target=/server,readonly' in argv
    assert calls[0][-1] == "img"
    assert calls[-1] == ["docker", "rm", "--force", name]


def test_options_come_in_addition_to_the_hardening(tmp_path: Path) -> None:
    with sandboxed(tmp_path, ["x"], "img", recorder([]), ["--dns=127.0.0.1"]) as argv:
        options = argv[: argv.index("--")]
    assert set(HARDENING) <= set(options)
    assert "--dns=127.0.0.1" in options
    assert "--env=HOME=/tmp" not in options


def test_hardening_matches_the_plan() -> None:
    planned = {
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=128",
        "--memory=512m",
        "--user=10001:10001",
    }
    assert planned <= set(HARDENING)


def test_container_is_removed_after_an_error(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    with (
        pytest.raises(RuntimeError, match="boom"),
        sandboxed(tmp_path, ["x"], "img", recorder(calls)),
    ):
        raise RuntimeError("boom")
    assert calls[-1][1] == "rm"


def test_docker_problems(tmp_path: Path) -> None:
    missing = ProcessOutput(1, "", "No such image: img\n")
    with (
        pytest.raises(SandboxError, match="docker image failed: No such image: img"),
        sandboxed(tmp_path, ["x"], "img", recorder([], image=missing)),
    ):
        pytest.fail("the server must not start")
    with (
        pytest.raises(SandboxError, match="docker rm failed: daemon gone"),
        sandboxed(tmp_path, ["x"], "img", recorder([], rm=ProcessOutput(1, "", "daemon gone"))),
    ):
        pass
    busy = ProcessOutput(1, "", "removal of container x is already in progress")
    with sandboxed(tmp_path, ["x"], "img", recorder([], rm=busy)):
        pass

    def no_docker(_argv: Sequence[str], _timeout: float) -> ProcessOutput:
        raise FileNotFoundError

    with (
        pytest.raises(SandboxError, match="docker not found"),
        sandboxed(tmp_path, ["x"], "img", no_docker),
    ):
        pytest.fail("the server must not start")
