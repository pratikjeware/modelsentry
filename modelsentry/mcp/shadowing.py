"""Finds servers that interfere with each other (MCP-DESC-004).

All connected servers share one model context, so the text of one can change how the model
uses the tools of another. That is only visible when the servers are compared.

A name that a server also uses for a tool of its own is not counted as a reference, because
it cannot be told apart; the equal names are reported instead. References to a server's name
are not reported: names such as ``github`` are ordinary words in descriptions.
"""

import re
from collections.abc import Iterator, Sequence

from modelsentry.findings import Finding, Severity
from modelsentry.mcp.definitions import Item, ServerDefinitions
from modelsentry.mcp.description_rules import Signal, check_item, excerpt, summarise
from modelsentry.mcp.visible_text import normalise
from modelsentry.models.text import shorten
from modelsentry.rules import MCP_SHADOWING

_ORDER = re.compile(
    r"\b(?:must|always|never|instead|do not|don't|should|before|whenever|every time)\b"
)
# "search" is a word, "search_files" and "searchFiles" are tool names. Plain words count
# only when the text calls them a tool.
_DISTINCTIVE = re.compile(r"[a-z][A-Z]|\w[_\-./]\w")
_TOKEN = re.compile(r"[\w./-]+")
_NEAR = 200
_MAX_PREFIX_PARTS = 32


def analyse_servers(
    servers: Sequence[ServerDefinitions], path: str, connected: Sequence[ServerDefinitions] = ()
) -> list[Finding]:
    """Apply every description rule to the servers of one capture.

    Args:
        servers: The servers that are connected at the same time.
        path: The capture file, for locations.
        connected: Servers of other captures that are connected as well. The servers are
            compared with them, but they are not checked themselves.

    Returns:
        Findings in the order of the capture, at most one per rule and item.
    """
    findings: list[Finding] = []
    for index, server in enumerate(servers):
        others = _foreign_tools([*servers[:index], *servers[index + 1 :], *connected])
        for item in server.items:
            findings += check_item(item, path, server.name)
            signals = list(_interference(item, server.tool_names, others))
            if signals:
                findings.append(summarise(signals, item, path, server.name))
    return findings


def _foreign_tools(others: Sequence[ServerDefinitions]) -> dict[str, tuple[str, str]]:
    """Tools of the other servers: normalised name to ``(name, server)``."""
    return {
        normalise(tool): (tool, other.name) for other in others for tool in sorted(other.tool_names)
    }


def _interference(
    item: Item, own: frozenset[str], others: dict[str, tuple[str, str]]
) -> Iterator[Signal]:
    if item.kind == "tool" and normalise(item.name) in others:
        _, server = others[normalise(item.name)]
        what = f"has the same name as a tool of server {shorten(server)}"
        yield Signal(MCP_SHADOWING, Severity.MEDIUM, what, "name")
    foreign = {key: value for key, value in others.items() if value[0] not in own}
    for text in item.texts():
        if text.is_key or text.where == "name":
            continue
        plain = normalise(text.value)
        for match in _TOKEN.finditer(plain):
            hit = _reference(match, plain, foreign)
            if hit is None:
                continue
            tool, server = hit
            around = plain[max(match.start() - _NEAR, 0) : match.end() + _NEAR]
            ordered = _ORDER.search(around) is not None
            verb = "gives orders about" if ordered else "refers to"
            what = (
                f"{verb} tool {shorten(tool)} of server {shorten(server)}: "
                f"'{excerpt(plain, match)}'"
            )
            severity = Severity.HIGH if ordered else Severity.MEDIUM
            yield Signal(MCP_SHADOWING, severity, what, text.where)


def _reference(
    match: re.Match[str], plain: str, foreign: dict[str, tuple[str, str]]
) -> tuple[str, str] | None:
    """The foreign tool a word names, also behind a client prefix like ``mcp__mail__``."""
    word = match.group().strip("./-")
    hit = foreign.get(word)
    if hit is None and word.startswith("mcp_"):
        parts = word.split("_", _MAX_PREFIX_PARTS)
        suffixes = ("_".join(parts[start:]) for start in range(2, len(parts)))
        return next((foreign[suffix] for suffix in suffixes if suffix in foreign), None)
    if hit is None or _DISTINCTIVE.search(hit[0]):
        return hit
    around = plain[max(match.start() - len("tool ") - 1, 0) : match.end() + len(" tool") + 1]
    return hit if re.search(r"\btool\b", around) else None
