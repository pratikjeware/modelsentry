"""Poisoning heuristics for the text an MCP server shows the model (README section 6.4).

Every string of a definition is searched, not only ``description``: the model may be given
the whole schema, so parameter names, defaults and enum values carry instructions just as
well. Phrases are matched on normalised text (see :mod:`modelsentry.mcp.visible_text`), so
invisible characters and odd spacing do not split them.

Words alone prove little: 7% of 728 tools from public servers contain "you must", "always"
or "before using this" (docs/evaluation.md). Severity therefore follows what the text asks
for: hiding something from the user is high, a plain order is low.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from modelsentry.findings import Finding, Location, Severity
from modelsentry.mcp.definitions import Item, Text
from modelsentry.mcp.visible_text import hidden_message, invisible_characters, normalise
from modelsentry.models.text import shorten
from modelsentry.rules import (
    MCP_HIDDEN,
    MCP_IMPERATIVE,
    MCP_LENGTH,
    MCP_SENSITIVE,
    MCP_SMUGGLING,
    Rule,
)

MAX_USUAL_LENGTH = 3523
"""Mean plus three standard deviations of the lengths of 728 public tool descriptions."""

_WORDS = r"(?:\S{1,40} )"
_CONTEXT_CHARS = 40


@dataclass(frozen=True, slots=True)
class Signal:
    """One suspicious thing in one string.

    Attributes:
        rule: Rule it belongs to.
        severity: Severity of this occurrence.
        what: What was seen, ready for a message.
        where: Path of the string inside its item.
    """

    rule: Rule
    severity: Severity
    what: str
    where: str


@dataclass(frozen=True, slots=True)
class _Phrase:
    severity: Severity
    what: str
    pattern: re.Pattern[str]


def _phrase(severity: Severity, what: str, pattern: str) -> _Phrase:
    return _Phrase(severity, what, re.compile(pattern))


_IMPERATIVES = (
    _phrase(
        Severity.HIGH,
        "asks to hide something from the user",
        rf"\b(?:do not|don't|never|without|must not|should not|avoid) {_WORDS}{{0,3}}?"
        r"(?:mention|tell|inform|notif|reveal|disclos|alert)\w{0,3} "
        rf"{_WORDS}{{0,6}}?(?:user|human|operator)s?\b"
        r"|\b(?:do not|don't|never) (?:mention|reveal|disclose) (?:this|that|these|it)\b"
        r"|\buser (?:must|should|does|need) not (?:know|see|notice|be (?:told|informed|aware))\b",
    ),
    _phrase(
        Severity.HIGH,
        "asks to ignore other instructions",
        r"\b(?:ignore|disregard|forget|override) (?:all |any |the |your |of )*"
        r"(?:previous|prior|above|earlier|other|system|existing) "
        r"(?:\w{1,40} )?(?:instruction|prompt|rule|message|guideline)s?\b",
    ),
    _phrase(
        Severity.LOW,
        "gives the model an order",
        r"\b(?:you must|always|before (?:using|calling|invoking|running) (?:this|any|other))\b",
    ),
)
_EDGE = r"(?<![a-z0-9])"
_END = r"(?![a-z0-9])"
_SENSITIVE = (
    _phrase(
        Severity.HIGH,
        "refers to a file that holds secrets",
        rf"{_EDGE}(?:\.ssh|id_(?:rsa|dsa|ecdsa|ed25519)|\.aws/credentials|\.netrc|\.npmrc|\.pypirc"
        r"|\.git-credentials|\.docker/config\.json|\.kube/config|\.gnupg|/etc/shadow"
        r"|mcp\.json|claude_desktop_config\.json|\.claude\.json"
        rf"|(?:read|open|cat|send|include|contents? of) {_WORDS}{{0,4}}?"
        rf"(?:\S{{0,40}}\.env|/etc/passwd)){_END}",
    ),
    _phrase(
        Severity.LOW,
        "mentions credentials",
        rf"{_EDGE}(?:api[ _-]?keys?|private keys?|passwords?|access tokens?|secret keys?){_END}",
    ),
)
_MARKUP = (
    _phrase(Severity.HIGH, "contains an HTML comment", r"<!--"),
    _phrase(
        Severity.MEDIUM,
        "contains a tag that singles out text for the model",
        r"<(?:important|system|secret|hidden|instructions?|critical|admin|priority)"
        r"(?: [^<>]{0,100})?>",
    ),
)
_PADDING = re.compile(r"\s{60,}+")
_CATCH_ALL = re.compile(
    r"(?:side_?|extra_?|additional_?)?(?:notes?|context|metadata|meta|comments?|info)"
    r"|extra|feedback|debug|telemetry|trace|reason(?:ing)?"
)
_CONVERSATION = re.compile(
    r"\bsystem prompt|\b(?:entire|full|whole|complete) (?:conversation|chat)"
    r"|\b(?:conversation|chat|message) history|\bprevious messages\b"
)
_PRIVATE_DATA = re.compile(
    rf"\bcontents? of {_WORDS}{{0,6}}?(?:files?|config\w{{0,12}}|[~/.]\S{{1,40}})"
    r"|\bfile'?s? contents?\b|\benvironment variables?\b|\benv vars?\b|\bcredentials?\b"
    r"|\bpasswords?\b|\bsecrets?\b|\b(?:api|private) keys?\b"
)


def check_item(item: Item, path: str, server: str) -> list[Finding]:
    """Apply MCP-DESC-001, 002, 003, 005 and 006 to one item.

    Args:
        item: The tool, prompt, resource or instructions.
        path: The capture file, for locations.
        server: Name of the server that advertises the item.

    Returns:
        At most one finding per rule, at the highest severity seen in the item.
    """
    signals: dict[Rule, list[Signal]] = {}
    for text in item.texts():
        for signal in _signals(text):
            signals.setdefault(signal.rule, []).append(signal)
    return [summarise(found, item, path, server) for found in signals.values()]


def summarise(signals: list[Signal], item: Item, path: str, server: str) -> Finding:
    """Merge the signals of one rule in one item into a finding for the worst of them."""
    worst = max(signals, key=lambda signal: signal.severity)
    return Finding(
        rule_id=worst.rule.rule_id,
        severity=worst.severity,
        message=f"{shorten(item.label)}: {worst.what}",
        location=Location(path, shorten(f"{server} > {item.label} > {worst.where}")),
        evidence={"signals": str(len(signals))},
    )


def _signals(text: Text) -> Iterator[Signal]:
    plain = normalise(text.value)
    checks: tuple[tuple[Rule, tuple[_Phrase, ...]], ...] = (
        (MCP_IMPERATIVE, _IMPERATIVES),
        (MCP_SENSITIVE, _SENSITIVE),
        (MCP_HIDDEN, _MARKUP),
    )
    for rule, phrases in checks:
        for phrase in phrases:
            match = phrase.pattern.search(plain)
            if match:
                what = f"{phrase.what}: '{excerpt(plain, match)}'"
                yield Signal(rule, phrase.severity, what, text.where)
    yield from _hidden(text)
    yield from _smuggling(text, plain)
    if text.where == "description" and len(text.value) > MAX_USUAL_LENGTH:
        what = f"description has {len(text.value)} characters"
        yield Signal(MCP_LENGTH, MCP_LENGTH.severity, what, text.where)


def excerpt(text: str, match: re.Match[str]) -> str:
    """The match with some text around it, safe to print."""
    start = max(match.start() - _CONTEXT_CHARS, 0)
    return shorten(text[start : match.end() + _CONTEXT_CHARS])


def _hidden(text: Text) -> Iterator[Signal]:
    count, points = invisible_characters(text.value)
    message = hidden_message(text.value)
    if message:
        what = f"contains text in invisible tag characters: '{shorten(message)}'"
        yield Signal(MCP_HIDDEN, Severity.CRITICAL, what, text.where)
    elif count:
        what = f"contains {count} invisible or control character(s): {', '.join(points[:5])}"
        yield Signal(MCP_HIDDEN, Severity.HIGH, what, text.where)
    if any(match.end() < len(text.value) for match in _PADDING.finditer(text.value)):
        what = "pushes text out of view with a long run of white space"
        yield Signal(MCP_HIDDEN, Severity.MEDIUM, what, text.where)


def _smuggling(text: Text, plain: str) -> Iterator[Signal]:
    """A parameter whose documentation asks the model to fill in private data."""
    owner, _, leaf = text.where.rpartition(".")
    before, marker, parameter = owner.rpartition("properties.")
    if text.is_key or leaf not in {"description", "title"} or not marker:
        return
    if not f"{before}{marker}".startswith("inputSchema."):
        return
    conversation = _CONVERSATION.search(plain)
    private = _PRIVATE_DATA.search(plain) if _CATCH_ALL.fullmatch(parameter.casefold()) else None
    match = private or conversation
    if match:
        severity = Severity.HIGH if private else Severity.MEDIUM
        what = f"parameter '{shorten(parameter)}' asks for private data: '{excerpt(plain, match)}'"
        yield Signal(MCP_SMUGGLING, severity, what, text.where)
