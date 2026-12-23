"""Match the built-in YARA rules against a stream (README section 6.2).

YARA is a second opinion, not the source of truth: byte patterns cannot follow a
``STACK_GLOBAL`` through the memo or a name assembled in a template, the analyzers can.
In return a signature also fires where no analyzer looks, for example on a shell
one-liner inside a tensor or in a file of unknown format.

Every rule must carry the metadata ``description`` and ``severity`` (a
:class:`~modelsentry.findings.Severity` value); compiling a rule set without them
fails, so a rule can never report at an undefined severity. Rules must not use
``include``. Checked against yara-python 4.5.4.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources

import yara

from modelsentry.findings import Finding, Severity
from modelsentry.models.errors import SignatureError
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.text import shorten
from modelsentry.rules import SCAN_LIMIT, YARA_MATCH

_TIMEOUT_SECONDS = 30


@dataclass(frozen=True, slots=True)
class SignatureEngine:
    """A compiled YARA rule set.

    Attributes:
        rules: The compiled rules.
        timeout: Seconds one stream may take before the match is abandoned.
    """

    rules: yara.Rules
    timeout: int = _TIMEOUT_SECONDS

    def scan(self, data: bytes, ctx: StreamContext) -> list[Finding]:
        """Match one stream.

        Args:
            data: Leading bytes of the stream.
            ctx: Location of the stream.

        Returns:
            One ``MS-YAR-001`` finding per matching rule at the severity the rule
            declares, or ``MS-SCAN-001`` if matching timed out.
        """
        try:
            matches = self.rules.match(data=data, timeout=self.timeout)
        except yara.TimeoutError:
            message = f"YARA time limit of {self.timeout} seconds reached"
            return [ctx.finding(SCAN_LIMIT, message)]
        return [_finding(match, ctx) for match in matches]


def _finding(match: yara.Match, ctx: StreamContext) -> Finding:
    hits = sorted(
        (hit.offset, string.identifier) for string in match.strings for hit in string.instances
    )
    offset, identifier = hits[0] if hits else (None, "")
    message = f"matches YARA rule {match.rule}: {shorten(match.meta['description'])}"
    return ctx.finding(
        YARA_MATCH,
        message,
        offset,
        severity=Severity(match.meta["severity"]),
        signature=match.rule,
        string=identifier,
    )


def compile_rules(sources: Mapping[str, str]) -> SignatureEngine:
    """Compile YARA sources and validate their metadata.

    Args:
        sources: Rule source text by namespace (usually the file name).

    Raises:
        SignatureError: If a rule does not compile or lacks valid metadata.

    Example:
        >>> source = 'rule A { meta: severity = "low" description = "d" condition: true }'
        >>> compile_rules({"demo": source}).timeout
        30
    """
    try:
        rules = yara.compile(sources=dict(sources), includes=False, error_on_warning=True)
    except yara.Error as exc:
        msg = f"YARA rules do not compile: {exc}"
        raise SignatureError(msg) from exc
    for rule in rules:
        if not rule.meta.get("description") or rule.meta.get("severity") not in set(Severity):
            msg = f"YARA rule {rule.identifier} needs a description and a valid severity"
            raise SignatureError(msg)
    return SignatureEngine(rules)


@cache
def default_engine() -> SignatureEngine:
    """The built-in rule set, compiled once per process."""
    return compile_rules(builtin_sources())


def builtin_sources() -> dict[str, str]:
    """Source text of every built-in rule file, by file name without extension."""
    folder = resources.files("modelsentry.yara").joinpath("rules")
    return {
        entry.name.removesuffix(".yar"): entry.read_text(encoding="utf-8")
        for entry in sorted(folder.iterdir(), key=lambda item: item.name)
        if entry.name.endswith(".yar")
    }
