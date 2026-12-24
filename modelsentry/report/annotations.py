"""Annotations for GitHub Actions: findings as workflow commands (ADR 0017).

GitHub shows a code scanning alert in a pull request only if its lines are in the diff. Model
files are binary and have no lines, so their alerts would stay invisible there. Annotations
of the job have no such condition. Syntax and escaping were checked on 2026-12-24 in
``actions/toolkit``, ``packages/core/src/command.ts``.
"""

from collections.abc import Sequence

from modelsentry.findings import Finding, ScanResult, Severity
from modelsentry.models.text import printable

MAX_ANNOTATIONS = 10
"""GitHub shows at most ten annotations of one kind per step."""
_COMMANDS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "notice",
    Severity.INFO: "notice",
}


def github_annotations(results: Sequence[ScanResult]) -> str:
    """Render the worst findings as workflow commands, one per line.

    Args:
        results: Results in scan order, with paths relative to the root of the repository.

    Returns:
        Text for the standard output of a step. Line breaks in the quoted file names and
        contents are escaped, so they cannot start a command of their own.
    """
    findings = sorted(
        (finding for result in results for finding in result.findings),
        key=lambda finding: finding.severity.rank,
        reverse=True,
    )
    return "".join(f"{_command(finding)}\n" for finding in findings[:MAX_ANNOTATIONS])


def _command(finding: Finding) -> str:
    title = f"{finding.rule_id} ({finding.severity})"
    message = f"{finding.location}: {finding.message}"
    return (
        f"::{_COMMANDS[finding.severity]} file={_property(finding.location.path)},"
        f"title={_property(title)}::{_data(message)}"
    )


def _data(text: str) -> str:
    return printable(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _property(text: str) -> str:
    return _data(text).replace(":", "%3A").replace(",", "%2C")
