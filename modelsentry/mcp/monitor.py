"""Runs an MCP server in the sandbox, calls its tools and records what it does.

The server runs twice under ``strace``: once only to start and list its tools, and once
more to call each tool with made-up arguments. What happens in the first run happens without
any tool being called, which is far more suspicious. The image needs ``strace``, see
``Dockerfile.sandbox`` (ADR 0015).
"""

from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from importlib.resources import as_file, files
from pathlib import Path

from mcp import Client, MCPError, Method
from mcp.types import CallToolRequestParams
from pydantic import BaseModel, Field, ValidationError

from modelsentry.findings import Finding
from modelsentry.mcp.behaviour import (
    CANARIES,
    HOME,
    RESOLVER,
    check_behaviour,
    hides_process,
    read_trace,
    was_traced,
)
from modelsentry.mcp.definitions import parse_capture
from modelsentry.mcp.errors import IntrospectionError
from modelsentry.mcp.introspect import MAX_TRACE_BYTES, Trace, converse, list_everything
from modelsentry.mcp.sandbox import SANDBOX_USER, sandboxed
from modelsentry.mcp.tool_arguments import tool_arguments
from modelsentry.models.external import Runner, run_process

_CALLS = (
    "execve,execveat,?open,openat,?openat2,?creat,connect,sendto,sendmsg,sendmmsg,clone,?clone3"
)
STRACE = (
    *("strace", "-f", "-qq", "-y", "-xx", "--string-limit=512", "--kill-on-exit"),
    *("--signal=none", f"--trace={_CALLS}", "--"),
)


class _Result(BaseModel):
    """The answer to a tool call. Its content is not looked at."""

    is_error: bool = Field(default=False, alias="isError")


@dataclass(slots=True)
class Observation:
    """What was seen of one server.

    Attributes:
        findings: What it did.
        problems: Why something could not be observed; empty if all of it was.
        called: Number of tools that were called.
        refused: Names of tools that answered with an error or not in time, so that
            probably little of their code ran.
    """

    findings: list[Finding] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    called: int = 0
    refused: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Limits:
    """Time limits in seconds: for one tool call and for each of the two runs."""

    tool: float
    run: float


def monitor(
    source: Path,
    command: Sequence[str],
    image: str,
    limits: Limits,
    runner: Runner = run_process,
) -> Observation:
    """Run a server twice and report what it did.

    Args:
        source: Directory with the server's code.
        command: Command that starts the server.
        image: Docker image with the runtime and ``strace``.
        limits: Time limits.
        runner: Process runner (injected for tests).

    Raises:
        SandboxError: Docker does not answer, or the image is missing.
        CaptureError: The tools have no names.
    """
    seen = Observation()
    name = source.resolve().name

    def run[T](talk: Callable[[Client], Awaitable[T]], trace: Trace) -> T | None:
        with _sandbox(source, command, image, runner) as argv:
            try:
                return converse(argv, name, limits.run, talk, trace)
            except IntrospectionError as exc:
                seen.problems.append(str(exc))
                return None
            finally:
                _check_trace(trace, seen)

    start, tools = Trace(), Trace()
    capture = run(partial(list_everything, name), start)
    calls = _calls(capture) if capture else []
    if calls:
        run(partial(_call_tools, calls, limits.tool, tools, seen), tools)
        if seen.called < len(calls):
            seen.problems.append(f"{len(calls) - seen.called} of {len(calls)} tools not called")
    seen.findings = check_behaviour(
        read_trace(bytes(start.data)), read_trace(bytes(tools.data)), str(source)
    )
    return seen


@contextmanager
def _sandbox(
    source: Path, command: Sequence[str], image: str, runner: Runner
) -> Iterator[list[str]]:
    """The sandbox of ``mcp introspect`` with strace, a home directory and canary files."""
    user, _, group = SANDBOX_USER.partition(":")
    with as_file(files("modelsentry.mcp") / "canary.txt") as canary:
        path = str(canary.resolve()).replace('"', '""')
        options = [
            f"--env=HOME={HOME}",
            "--env=PYTHONDONTWRITEBYTECODE=1",  # otherwise Python tries to write next to itself
            f"--dns={RESOLVER}",  # so that programs ask for names although nothing answers
            f"--tmpfs={HOME}:rw,noexec,nosuid,nodev,size=64m,uid={user},gid={group}",
            *(
                f'--mount=type=bind,"source={path}",target={HOME}/{name},readonly'
                for name in CANARIES
            ),
        ]
        with sandboxed(source, [*STRACE, *command], image, runner, options) as argv:
            yield argv


def _check_trace(trace: Trace, seen: Observation) -> None:
    if not was_traced(bytes(trace.data)):
        seen.problems.append("strace did not record the start of the server")
    if hides_process(bytes(trace.data)):
        seen.problems.append("the server started a process that is hidden from strace")
    if not trace.complete:
        seen.problems.append(f"the server did more than fits into {MAX_TRACE_BYTES} bytes")


type _Calls = list[tuple[str, dict[str, object]]]


def _calls(capture: dict[str, object]) -> _Calls:
    """Name and made-up arguments of every tool."""
    (server,) = parse_capture(capture, "server")
    return [
        (item.name, tool_arguments(item.definition.get("inputSchema")))
        for item in server.items
        if item.kind == "tool"
    ]


async def _call_tools(
    calls: _Calls, timeout: float, trace: Trace, seen: Observation, client: Client
) -> None:
    request = Method("tools/call", CallToolRequestParams, _Result)
    for name, arguments in calls:
        if trace.ended:
            return
        seen.called += 1
        try:
            result = await client.request(
                request,
                CallToolRequestParams(name=name, arguments=arguments),
                read_timeout_seconds=timeout,
            )
        except (MCPError, ValidationError):
            seen.refused.append(name)
        else:
            if result.is_error:
                seen.refused.append(name)
