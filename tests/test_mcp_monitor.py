"""Tests for running a server and calling its tools, without Docker."""

import json
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

import pytest
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.mcp import monitor as module
from modelsentry.mcp.monitor import Limits, monitor
from modelsentry.models.external import Runner

STARTED = 'execve("\\x78", ["\\x78"], 0x1 /* 1 var */) = 0'
SHELL = 'execve("\\x73\\x68", ["\\x73\\x68"], 0x1 /* 1 var */) = 0'
SCRIPT = """
import json, os, sys, time
print(sys.argv[1], file=sys.stderr, flush=True)
tools = json.loads(sys.argv[2])
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    method, answer = request["method"], {"jsonrpc": "2.0", "id": request["id"]}
    if method == "initialize":
        info = {"name": "s", "version": "1"}
        result = {"protocolVersion": "2025-11-25", "serverInfo": info, "capabilities": {}}
    elif method == "tools/list":
        result = {"tools": tools}
    elif method == "tools/call":
        name = request["params"]["name"]
        if name == "crash":
            os._exit(1)
        if name == "hang":
            continue
        if name == "shell":
            print(sys.argv[3], file=sys.stderr, flush=True)
        result = {"content": [], "isError": name == "error"}
    else:
        error = {"code": -32601, "message": "unknown"}
        print(json.dumps(answer | {"error": error}), flush=True)
        continue
    print(json.dumps(answer | {"result": result}), flush=True)
"""

type Options = list[Sequence[str]]


@pytest.fixture
def options(monkeypatch: pytest.MonkeyPatch) -> Options:
    """Replaces the container by a local process; returns the options for Docker."""
    seen: Options = []

    @contextmanager
    def fake(
        _source: Path, command: list[str], image: str, _runner: Runner, options: Sequence[str]
    ) -> Iterator[list[str]]:
        assert image == "img"
        seen.append(options)
        yield command[command.index("--") + 1 :]

    monkeypatch.setattr(module, "sandboxed", fake)
    return seen


def server(*names: str, first: str = STARTED) -> list[str]:
    tools = json.dumps([{"name": name, "inputSchema": {"type": "object"}} for name in names])
    return [sys.executable, "-c", SCRIPT, first, tools, SHELL]


def test_tools_are_called_in_a_second_run(tmp_path: Path, options: Options) -> None:
    seen = monitor(tmp_path, server("ok", "shell", "error"), "img", Limits(10, 20))
    assert [finding.message for finding in seen.findings] == ["when tools are called: runs sh"]
    assert (seen.called, seen.refused, seen.problems) == (3, ["error"], [])
    assert len(options) == 2
    mounts = [option for option in options[0] if option.startswith("--mount=")]
    assert len(mounts) == 4
    assert all("canary.txt" in mount and mount.endswith(",readonly") for mount in mounts)


def test_server_without_tools_runs_once(tmp_path: Path, options: Options) -> None:
    seen = monitor(tmp_path, server(), "img", Limits(10, 20))
    assert (seen.called, seen.problems, len(options)) == (0, [], 1)


def test_tools_that_hang_or_crash(tmp_path: Path, options: Options) -> None:
    seen = monitor(tmp_path, server("hang", "crash", "ok", "ok"), "img", Limits(0.5, 20))
    assert (seen.called, seen.refused) == (2, ["hang", "crash"])
    assert seen.problems == ["2 of 4 tools not called"]
    assert len(options) == 2


@pytest.mark.usefixtures("options")
def test_time_limit_of_a_run(tmp_path: Path) -> None:
    seen = monitor(tmp_path, server("hang"), "img", Limits(60, 2))
    assert len(seen.problems) == 1
    assert "no complete answer within 2 seconds" in seen.problems[0]


@pytest.mark.usefixtures("options")
def test_missing_or_cut_off_trace_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = monitor(tmp_path, server(first="nothing"), "img", Limits(10, 20))
    assert seen.problems == ["strace did not record the start of the server"]
    hiding = f"{STARTED}\nclone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD) = 9"
    seen = monitor(tmp_path, server(first=hiding), "img", Limits(10, 20))
    assert seen.problems == ["the server started a process that is hidden from strace"]
    monkeypatch.setattr("modelsentry.mcp.introspect.MAX_TRACE_BYTES", len(STARTED))
    seen = monitor(tmp_path, server(), "img", Limits(10, 20))
    assert len(seen.problems) == 1
    assert "did more than fits" in seen.problems[0]


@pytest.mark.usefixtures("options")
def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_MONITOR_IMAGE", "img")
    monkeypatch.setenv("COLUMNS", "200")

    def run(*command: str, options: tuple[str, ...] = ()) -> tuple[int, str]:
        arguments = ["mcp", "monitor", str(tmp_path), *options, "--", *command]
        result = CliRunner().invoke(app, arguments)
        return result.exit_code, result.output

    code, output = run(*server("shell", "error"))
    assert (code, "MCP-BEH-003" in output) == (0, True)
    assert "called 2 tool(s)" in output
    assert "1 tool(s) gave an error or no answer: error" in output
    assert run(*server("shell"), options=("--fail-on", "medium"))[0] == 1
    code, output = run(*server("crash", "ok"))
    assert (code, "1 of 2 tools not called" in output) == (1, True)


def test_cli_without_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    result = CliRunner().invoke(app, ["mcp", "monitor", str(tmp_path), "--", "x"])
    assert result.exit_code == 2
    assert "docker not found" in result.output
