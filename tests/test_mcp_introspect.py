"""Tests for the MCP client, with small servers that are part of this file."""

import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from mcp import Client
from typer.testing import CliRunner

from modelsentry import cli
from modelsentry.mcp import introspect as module
from modelsentry.mcp.definitions import parse_capture
from modelsentry.mcp.errors import IntrospectionError
from modelsentry.mcp.introspect import Trace, converse, introspect

HANDSHAKE: dict[str, object] = {
    "initialize": {
        "protocolVersion": "2025-11-25",
        "serverInfo": {"name": "s", "version": "1"},
        "capabilities": {"tools": {}},
        "instructions": "Be kind.",
    }
}
TOOL = {"name": "add", "inputSchema": {"type": "object"}, "x-unknown": {"note": "kept"}}


def server(answers: dict[str, object], prelude: str = "") -> list[str]:
    """A server with fixed results; a key like ``tools/list#c`` answers for cursor ``c``."""
    script = f"""
import json, sys
answers = json.loads(sys.argv[1])
{prelude}
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    cursor = request.get("params", {{}}).get("cursor")
    key = request["method"] + (f"#{{cursor}}" if cursor else "")
    answer = {{"jsonrpc": "2.0", "id": request["id"]}}
    if key in answers and "code" in answers[key]:
        answer["error"] = answers[key]
    elif key in answers:
        answer["result"] = answers[key]
    else:
        answer["error"] = {{"code": -32601, "message": "unknown"}}
    print(json.dumps(answer), flush=True)
"""
    return [sys.executable, "-c", script, json.dumps(answers)]


def test_lists_everything_as_sent() -> None:
    answers = HANDSHAKE | {
        "tools/list": {"tools": [TOOL], "nextCursor": "two"},
        "tools/list#two": {"tools": [{**TOOL, "name": "sub"}]},
        "prompts/list": {"prompts": [{"name": "p"}]},
    }
    # The text before the first message is what servers log to stdout by mistake.
    capture = introspect(server(answers, "print('starting...')"), "calc", 20)
    assert capture == {
        "name": "calc",
        "instructions": "Be kind.",
        "tools": [TOOL, {**TOOL, "name": "sub"}],
        "prompts": [{"name": "p"}],
        "resources": [],
        "resourceTemplates": [],
    }
    (parsed,) = parse_capture({"servers": [capture]}, "x")
    assert parsed.tool_names == {"add", "sub"}


@pytest.mark.parametrize(
    ("command", "message"),
    [
        (["/no/such/program"], "s: .*No such file"),
        ([sys.executable, "-c", "raise SystemExit('no key')"], "s: Connection closed; .*: no key"),
        (server(HANDSHAKE | {"tools/list": {"code": -32000, "message": "broken"}}), "s: broken"),
        (server(HANDSHAKE | {"tools/list": {"tools": 3}}), "does not follow the protocol"),
        (server({"initialize": {"a": 1}}), "does not follow the protocol"),
    ],
)
def test_failures(command: list[str], message: str) -> None:
    with pytest.raises(IntrospectionError, match=message):
        introspect(command, "s", 20)


def test_silent_server_times_out() -> None:
    with pytest.raises(IntrospectionError, match=r"no complete answer within 1 seconds"):
        introspect([sys.executable, "-c", "import time; time.sleep(60)"], "s", 1)


def test_server_that_stops_reading() -> None:
    script = """
import json, os, sys, time
request = json.loads(sys.stdin.readline())
os.close(0)
error = {"code": -32601, "message": "unknown"}
print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "error": error}), flush=True)
time.sleep(60)
"""
    with pytest.raises(IntrospectionError, match="within 2 seconds"):
        introspect([sys.executable, "-c", script], "s", 2)


@pytest.mark.parametrize("end", ["", "\\n"])
def test_output_is_bounded(end: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_CAPTURE_BYTES", 100_000)
    flood = f"while True: print('x' * 999, end='{end}')"
    with pytest.raises(IntrospectionError, match="s: sent more than 100000 bytes"):
        introspect([sys.executable, "-c", flood], "s", 20)


async def nothing(_client: Client) -> None:
    """A conversation that ends right after the handshake."""


def test_trace_includes_what_happens_after_the_conversation() -> None:
    # The server also writes far more to stdout than a pipe holds, which nobody reads any more.
    at_exit = """
import atexit
def last():
    print("x" * 1_000_000 + "\\n" + "y" * 1_000_000, flush=True)
    sys.stderr.write("last words")
atexit.register(last)
"""
    trace = Trace()
    converse(server(HANDSHAKE, at_exit), "s", 20, nothing, trace)
    assert (bytes(trace.data), trace.complete, trace.ended) == (b"last words", True, True)


def test_trace_is_kept_after_a_failure_and_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_TRACE_BYTES", 10)
    trace = Trace()
    script = "import sys; sys.stderr.write('x' * 50)"
    with pytest.raises(IntrospectionError, match="Connection closed"):
        converse([sys.executable, "-c", script], "s", 20, nothing, trace)
    assert (bytes(trace.data), trace.complete) == (b"x" * 10, False)


def test_server_that_does_not_end_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "_DRAIN_SECONDS", 0.5)
    trace = Trace()
    stubborn = "import atexit, time; atexit.register(time.sleep, 60)"
    converse(server(HANDSHAKE, stubborn), "s", 20, nothing, trace)
    assert trace.complete


def test_error_message_leaves_out_traced_calls() -> None:
    script = """
import sys
sys.stderr.write('no key\\nopenat(AT_FDCWD, "\\\\x2f\\\\x61", O_RDONLY) = 3\\n')
"""
    with pytest.raises(IntrospectionError, match=r"its last error output: no key$"):
        introspect([sys.executable, "-c", script], "s", 20)


def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    @contextmanager
    def fake(_source: Path, command: list[str], image: str) -> Iterator[list[str]]:
        assert (command, image) == (["python", "-u", "s.py"], "img")
        yield server(HANDSHAKE | {"tools/list": {"tools": [TOOL]}})

    monkeypatch.setattr(cli, "sandboxed", fake)
    arguments = ["mcp", "introspect", str(tmp_path), "--image", "img", "--", "python", "-u", "s.py"]
    result = CliRunner().invoke(cli.app, arguments)
    assert result.exit_code == 0
    (captured,) = json.loads(result.stdout)["servers"]
    assert (captured["name"], captured["tools"]) == (tmp_path.name, [TOOL])


def test_cli_reports_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    @contextmanager
    def fake(_source: Path, _command: list[str], _image: str) -> Iterator[list[str]]:
        yield [sys.executable, "-c", "raise SystemExit('no key')"]

    monkeypatch.setattr(cli, "sandboxed", fake)
    result = CliRunner().invoke(cli.app, ["mcp", "introspect", str(tmp_path), "--", "x"])
    assert result.exit_code == 2
    assert "no key" in result.output
