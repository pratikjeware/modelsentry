"""Asks a running MCP server what it offers, with the official MCP SDK (``mcp`` 2.4.1).

The SDK negotiates the protocol version and pages through the lists. Two parts are replaced:

* **Transport.** The SDK's own stdio transport reads lines of any length. The server is
  untrusted, so :class:`_BoundedStdio` stops after a fixed number of bytes.
* **Result types.** The SDK's models drop fields they do not know. The raw objects are kept
  instead, because an attack can sit in any field (see :mod:`modelsentry.mcp.definitions`).

:func:`introspect` calls no tool and reads no prompt or resource. :func:`converse` is the
common part of it and of :mod:`modelsentry.mcp.monitor`, which does call tools.
"""

import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from functools import partial
from types import TracebackType
from typing import cast

import anyio
from anyio.abc import ByteReceiveStream, ByteSendStream, Process, TaskGroup
from anyio.streams.buffered import BufferedByteReceiveStream
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from mcp import Client, MCPError, Method
from mcp.shared.message import SessionMessage
from mcp.types import METHOD_NOT_FOUND, PaginatedRequestParams, jsonrpc_message_adapter
from pydantic import BaseModel, ConfigDict, ValidationError

from modelsentry.mcp.definitions import MAX_CAPTURE_BYTES
from modelsentry.mcp.errors import IntrospectionError
from modelsentry.models.limits import MIB
from modelsentry.models.text import shorten

_MAX_ERROR_BYTES = 2000
_ERROR_LINES = 3
_DRAIN_SECONDS = 5.0
MAX_TRACE_BYTES = 128 * MIB
_TRACED = re.compile(
    r"(?:\\x[0-9a-f]{2}){2}|<\.\.\. \w+ resumed>|clone3?\("
)  # output of strace -xx
_LISTS = {
    "tools": "tools/list",
    "prompts": "prompts/list",
    "resources": "resources/list",
    "resourceTemplates": "resources/templates/list",
}


class _Page(BaseModel):
    """One page of any list, with every field as the server sent it."""

    model_config = ConfigDict(extra="allow")


@dataclass(slots=True)
class Trace:
    """Everything a process wrote to stderr, up to :data:`MAX_TRACE_BYTES`.

    Attributes:
        data: The recorded bytes.
        complete: Whether nothing was cut off.
        ended: Whether the server has closed its stdout, so that it cannot answer any more.
    """

    data: bytearray = field(default_factory=bytearray)
    complete: bool = True
    ended: bool = False

    def add(self, chunk: bytes) -> None:
        """Record more output."""
        left = MAX_TRACE_BYTES - len(self.data)
        self.complete = self.complete and len(chunk) <= left
        self.data += chunk[:left]


def introspect(command: Sequence[str], name: str, timeout: float) -> dict[str, object]:
    """Start a server, list everything it offers and stop it.

    Args:
        command: Command line that connects to the server, from
            :func:`modelsentry.mcp.sandbox.sandboxed`.
        name: Name of the server in the capture.
        timeout: Seconds for the whole conversation.

    Returns:
        One server's entry of a capture, as :func:`modelsentry.mcp.definitions.parse_capture`
        reads it.

    Raises:
        IntrospectionError: The server did not start, answer in time or follow the protocol.
    """
    return converse(command, name, timeout, partial(list_everything, name))


async def list_everything(name: str, client: Client) -> dict[str, object]:
    """Ask for the instructions and all lists; see :func:`introspect`."""
    capture: dict[str, object] = {"name": name, "instructions": client.instructions}
    for key, method in _LISTS.items():
        capture[key] = await _list_all(client, key, method)
    return capture


def converse[T](
    command: Sequence[str],
    name: str,
    timeout: float,
    talk: Callable[[Client], Awaitable[T]],
    trace: Trace | None = None,
) -> T:
    """Start a server, talk to it and stop it.

    Args:
        command: Command line that connects to the server.
        name: Name of the server, for error messages.
        timeout: Seconds for the whole conversation.
        talk: What to do once the connection is set up.
        trace: Records the complete stderr, also when an error is raised. The server then
            gets a few seconds to end by itself, so that nothing it does last is missed.

    Returns:
        The result of ``talk``.

    Raises:
        IntrospectionError: The server did not start, answer in time or follow the protocol.
    """
    return anyio.run(_converse, command, name, timeout, talk, trace)


async def _converse[T](
    command: Sequence[str],
    name: str,
    timeout: float,
    talk: Callable[[Client], Awaitable[T]],
    trace: Trace | None,
) -> T:
    transport = _BoundedStdio(command, trace)
    try:
        with anyio.fail_after(timeout):
            async with Client(transport) as client:
                return await talk(client)
    except TimeoutError as exc:
        reason = f"no complete answer within {timeout:g} seconds"
        raise IntrospectionError(transport.explain(name, reason)) from exc
    except (MCPError, ValidationError, OSError, ExceptionGroup) as exc:
        raise IntrospectionError(transport.explain(name, _reason(exc))) from exc


def _reason(exc: Exception) -> str:
    # The SDK wraps errors that happen while the connection is set up.
    while isinstance(exc, ExceptionGroup):
        exc = exc.exceptions[0]
    if isinstance(exc, ValidationError):
        return f"answer does not follow the protocol: {exc.errors()[0]['msg']}"
    return str(exc)


async def _list_all(client: Client, key: str, method: str) -> list[object]:
    """Every entry of one list. Endless paging ends at the byte or the time limit."""
    request = Method(method, PaginatedRequestParams, _Page)
    entries: list[object] = []
    cursor: str | None = None
    while True:
        try:
            page = await client.request(request, PaginatedRequestParams(cursor=cursor))
        except MCPError as exc:
            # Asked for even if not announced: a client might do so too.
            if exc.code == METHOD_NOT_FOUND and not entries:
                return []
            raise
        fields = page.model_extra or {}
        found = fields.get(key)
        entries += found if isinstance(found, list) else []
        cursor = fields.get("nextCursor")
        if cursor is None:
            return entries


class _BoundedStdio:
    """An MCP transport over the pipes of a process that may not send without limit."""

    # anyio.open_process connects all three pipes, hence the casts below.

    def __init__(self, command: Sequence[str], trace: Trace | None = None) -> None:
        self._command = command
        self._trace = trace
        self._stderr_closed = anyio.Event()
        self._left = MAX_CAPTURE_BYTES
        self._errors = bytearray()
        self._process: Process
        self._tasks: TaskGroup

    def explain(self, name: str, reason: str) -> str:
        """An error message with the most likely cause."""
        if self._left <= 0:
            return f"{name}: sent more than {MAX_CAPTURE_BYTES} bytes"
        lines = self._errors.decode(errors="replace").splitlines()
        said_lines = [line for line in lines if line.strip() and not _TRACED.search(line)]
        last = [shorten(line) for line in said_lines][-_ERROR_LINES:]
        said = f"; its last error output: {' | '.join(last)}" if last else ""
        return f"{name}: {shorten(reason)}{said}"

    async def __aenter__(
        self,
    ) -> tuple[
        MemoryObjectReceiveStream[SessionMessage | Exception],
        MemoryObjectSendStream[SessionMessage],
    ]:
        self._process = await anyio.open_process(self._command)
        self._tasks = await anyio.create_task_group().__aenter__()
        incoming, received = anyio.create_memory_object_stream[SessionMessage | Exception](0)
        to_send, outgoing = anyio.create_memory_object_stream[SessionMessage](0)
        self._tasks.start_soon(self._read, incoming)
        self._tasks.start_soon(self._write, outgoing)
        self._tasks.start_soon(self._keep_errors)
        return received, to_send

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._trace is not None:
            with anyio.move_on_after(_DRAIN_SECONDS, shield=True):
                await cast(ByteSendStream, self._process.stdin).aclose()
                await self._stderr_closed.wait()
        self._tasks.cancel_scope.cancel()
        await self._tasks.__aexit__(None, None, None)
        if self._process.returncode is None:
            self._process.kill()
        with anyio.CancelScope(shield=True):
            await self._process.aclose()

    async def _read(self, incoming: MemoryObjectSendStream[SessionMessage | Exception]) -> None:
        stdout = cast(ByteReceiveStream, self._process.stdout)
        lines = BufferedByteReceiveStream(stdout)
        async with incoming:
            while self._left > 0:
                try:
                    line = await lines.receive_until(b"\n", self._left)
                except anyio.IncompleteRead:
                    break
                except anyio.DelimiterNotFound:
                    self._left = 0
                    break
                self._left -= len(line) + 1
                try:
                    await incoming.send(_message(line))
                except anyio.BrokenResourceError:
                    break  # the session is over
        if self._trace is not None:
            self._trace.ended = True
            async for _ in stdout:
                pass  # a server that cannot write would not come to its end

    async def _write(self, outgoing: MemoryObjectReceiveStream[SessionMessage]) -> None:
        stdin = cast(ByteSendStream, self._process.stdin)
        async with outgoing:
            async for item in outgoing:
                text = item.message.model_dump_json(by_alias=True, exclude_unset=True)
                try:
                    await stdin.send(text.encode() + b"\n")
                except (anyio.BrokenResourceError, OSError):
                    return  # the server has ended; the closed stdout tells the session

    async def _keep_errors(self) -> None:
        async for chunk in cast(ByteReceiveStream, self._process.stderr):
            self._errors += chunk
            del self._errors[:-_MAX_ERROR_BYTES]
            if self._trace is not None:
                self._trace.add(chunk)
        self._stderr_closed.set()


def _message(line: bytes) -> SessionMessage | Exception:
    try:
        return SessionMessage(jsonrpc_message_adapter.validate_json(line))
    except ValueError as exc:
        # Servers print logs to stdout by mistake. The SDK reports and goes on.
        return exc
