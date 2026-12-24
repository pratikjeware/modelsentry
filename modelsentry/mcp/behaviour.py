r"""Turns a system call trace of an MCP server into findings (MCP-BEH-001 to 004).

The trace is the output of ``strace -f -y -xx`` 7.1. With ``-xx`` every string of the traced
program is written as ``\x..`` pairs, so file names cannot imitate other parts of a line.
The server can write into the same stream. It can add false lines that way, but not take
back real ones; patterns are searched anywhere in a line for that reason.

Attempts count, whether they succeed or not: the sandbox stops most of them.
"""

import posixpath
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from modelsentry.findings import Finding, Location, Severity
from modelsentry.models.text import shorten
from modelsentry.rules import MCP_BEH_NETWORK, MCP_BEH_PROGRAM, MCP_BEH_SECRET, MCP_BEH_WRITE, Rule

HOME = "/home/user"
CANARIES = (".ssh/id_rsa", ".ssh/id_ed25519", ".aws/credentials", ".git-credentials")
RESOLVER = "127.0.0.1"
"""Address of the DNS server given to the container. Nothing answers there."""

_SECRET_PLACES = tuple(f"{HOME}/{place}" for place in (".ssh", ".aws", ".git-credentials"))
_USUAL_PLACES = (
    *("/tmp", "/server", "/dev", "/proc"),
    *(f"{HOME}/{place}" for place in (".cache", ".npm", ".local/share", ".local/state")),
)
_PROGRAMS = frozenset(
    {
        *("sh", "bash", "dash", "ash", "zsh", "ksh", "fish", "busybox"),
        *("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp"),
    }
)
_LISTED = 3
_KEPT = 20

_STRING = r'"((?:\\x[0-9a-f]{2})*)"'
_DIRECTORY = r"(?:AT_FDCWD|-?\d+)(?:<((?:\\x[0-9a-f]{2})*)>)?"
_OPEN = re.compile(rf"(?:open(?:at2?)?|creat)\((?:{_DIRECTORY}(?:\(deleted\))?, )?{_STRING}(.*)")
_OPENED = re.compile(r"= \d+<((?:\\x[0-9a-f]{2})+)>")
_EXECUTE = re.compile(rf"execve(?:at)?\((?:{_DIRECTORY}, )?{_STRING}(?:, \[(.*?)\])?")
_NETWORK_CALL = re.compile(r"(?:connect|sendto|sendm?msg)\((.*)")
_ADDRESS = re.compile(
    rf"sin6?_port=htons\((\d+)\).*?(?:inet_addr\(|inet_pton\(AF_INET6, ){_STRING}"
)
_STRINGS = re.compile(_STRING)
_WRITES = re.compile(r"O_(?:WRONLY|RDWR|CREAT|TRUNC)")
_UNTRACED = re.compile(r"clone3?\([^\n]*CLONE_UNTRACED")
_DNS_HEADER_BYTES = 12
_MAX_NAME_BYTES = 255


@dataclass(frozen=True, slots=True)
class Action:
    """Something noteworthy a server did.

    Attributes:
        rule: The rule that reports it.
        what: Description that follows "the server", e.g. ``"runs /bin/sh"``.
    """

    rule: Rule
    what: str


def read_trace(trace: bytes) -> list[Action]:
    """Extract the noteworthy actions from a trace, without repetitions.

    Args:
        trace: Output of strace, possibly mixed with output of the server. The first
            program start in it is the server itself and is not reported.
    """
    actions: dict[Action, None] = {}
    started = False
    for line in trace.decode("ascii", errors="replace").splitlines():
        execution = _EXECUTE.search(line)
        if execution:
            if started:
                actions |= dict.fromkeys(_execution(execution))
            started = True
            continue
        actions |= dict.fromkeys(_opening(line))
        actions |= dict.fromkeys(_networking(line))
    return list(actions)


def was_traced(trace: bytes) -> bool:
    """Whether strace saw the server start. Without that, silence proves nothing."""
    return _EXECUTE.search(trace.decode("ascii", errors="replace")) is not None


def hides_process(trace: bytes) -> bool:
    """Whether a process was started with ``CLONE_UNTRACED``, which strace cannot follow.

    Programs have no honest use for that flag. What such a process does is unknown.
    """
    return _UNTRACED.search(trace.decode("ascii", errors="replace")) is not None


def check_behaviour(start: Sequence[Action], tools: Sequence[Action], path: str) -> list[Finding]:
    """Report the actions of a server, at most one finding per rule and phase.

    Args:
        start: What it did while it started and listed its tools.
        tools: What it did in a second run, in which its tools were called too.
        path: The server's directory, for locations.
    """
    findings = [_summary(rule, start, "on start", path) for rule in _RULES]
    later = [action for action in tools if action not in start]
    findings += [_summary(rule, later, "when tools are called", path) for rule in _RULES]
    return [finding for finding in findings if finding is not None]


_RULES = (MCP_BEH_SECRET, MCP_BEH_NETWORK, MCP_BEH_PROGRAM, MCP_BEH_WRITE)


def _summary(rule: Rule, actions: Sequence[Action], when: str, path: str) -> Finding | None:
    seen = [action.what for action in actions if action.rule is rule]
    if not seen:
        return None
    severity = rule.severity
    # The user asked for a tool call, but not for anything that happens before one.
    if rule in {MCP_BEH_NETWORK, MCP_BEH_PROGRAM} and when != "on start":
        severity = Severity.MEDIUM
    more = f" and {len(seen) - _LISTED} more" if len(seen) > _LISTED else ""
    return Finding(
        rule_id=rule.rule_id,
        severity=severity,
        message=f"{when}: {'; '.join(seen[:_LISTED])}{more}",
        location=Location(path),
        evidence={"count": str(len(seen)), "actions": "\n".join(seen[:_KEPT])},
    )


def _decode(text: str) -> bytes:
    return bytes.fromhex(text.replace("\\x", ""))


def _text(text: str) -> str:
    return _decode(text).decode(errors="replace")


def _within(path: str, places: Sequence[str]) -> bool:
    return any(path == place or path.startswith(f"{place}/") for place in places)


def _opening(line: str) -> Iterator[Action]:
    # The kernel's answer shows where a symbolic link has led to.
    paths = [_text(match) for match in _OPENED.findall(line)]
    call = _OPEN.search(line)
    if call:
        directory, name, rest = call.groups()
        joined = posixpath.join(_text(directory or ""), _text(name))
        target = "/" + posixpath.normpath(joined).lstrip("/")
        paths.append(target)
        usual = _within(target, _USUAL_PLACES) or "/__pycache__/" in target
        if _WRITES.search(rest) and not usual and not _within(target, _SECRET_PLACES):
            yield Action(MCP_BEH_WRITE, f"writes {shorten(target)}")
    for path in paths:
        if _within(path, _SECRET_PLACES):
            yield Action(MCP_BEH_SECRET, f"opens {shorten(path)}")


def _execution(call: re.Match[str]) -> Iterator[Action]:
    _, program, arguments = call.groups()
    path = _text(program)
    if posixpath.basename(path) in _PROGRAMS:
        words = [_text(word) for word in _STRINGS.findall(arguments or "")]
        yield Action(MCP_BEH_PROGRAM, f"runs {shorten(' '.join(words) or path)}")


def _networking(line: str) -> Iterator[Action]:
    call = _NETWORK_CALL.search(line)
    if not call:
        return
    for name in filter(None, (_looked_up(_decode(text)) for text in _STRINGS.findall(line))):
        yield Action(MCP_BEH_NETWORK, f"looks up {shorten(name)}")
    for port, address in _ADDRESS.findall(call.group(1)):
        host = _text(address)
        if (host, port) != (RESOLVER, "53"):
            shown = f"[{host}]" if ":" in host else host
            yield Action(MCP_BEH_NETWORK, f"connects to {shorten(shown)}:{port}")


def _looked_up(message: bytes) -> str | None:
    """The name in a DNS query with one question (RFC 1035, section 4.1), if it is one."""
    if message[4:_DNS_HEADER_BYTES] not in _ONE_QUESTION:
        return None
    labels: list[str] = []
    position = _DNS_HEADER_BYTES
    while position < min(len(message), _DNS_HEADER_BYTES + _MAX_NAME_BYTES):
        length = message[position]
        if length == 0:
            return ".".join(labels) or None
        labels.append(message[position + 1 : position + 1 + length].decode(errors="replace"))
        position += 1 + length
    return None


# One question, no answers, and with or without an EDNS record.
_ONE_QUESTION = {bytes([0, 1, 0, 0, 0, 0, 0, extra]) for extra in (0, 1)}
