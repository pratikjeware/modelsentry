"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers (ADR 0016).

Field names follow the OASIS SARIF 2.1.0 specification. Which of them GitHub reads was
checked on 2026-12-24 in GitHub's documentation ("SARIF support for code scanning") and in
the source of ``github/codeql-action`` v4.39.7.
"""

import hashlib
import json
import os
import re
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import quote

from modelsentry import __version__
from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.rules import RULES, Rule, rule_url

SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    "d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub's bands: critical above 9.0, high from 7.0, medium from 4.0, low from 0.1. Rules
# of severity "info" have no score.
_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}
_LINK = re.compile(r"\](?=\()")
_RULE_INDEX = {rule.rule_id: index for index, rule in enumerate(RULES)}


def scan_sarif(results: Sequence[ScanResult]) -> str:
    """Serialise findings as a SARIF log with one run.

    Relative paths stay relative, so run the scan in the root of the repository if GitHub
    should show the findings next to the files.

    Args:
        results: Results in scan order.

    Returns:
        Pretty-printed JSON ending with a newline.

    Example:
        >>> json.loads(scan_sarif([]))["version"]
        '2.1.0'
    """
    driver = {
        "name": "ModelSentry",
        "version": __version__,
        "informationUri": "https://github.com/pratikjeware/modelsentry",
        "rules": [_rule(rule) for rule in RULES],
    }
    run = {
        "tool": {"driver": driver},
        "results": [_result(finding) for result in results for finding in result.findings],
    }
    document = {"$schema": SCHEMA_URI, "version": "2.1.0", "runs": [run]}
    return json.dumps(document, indent=2) + "\n"


def _rule(rule: Rule) -> dict[str, object]:
    url = rule_url(rule)
    properties: dict[str, object] = {"tags": ["security"]}
    if rule.severity in _SCORES:
        properties["security-severity"] = _SCORES[rule.severity]
    return {
        "id": rule.rule_id,
        "name": rule.title,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.summary},
        "helpUri": url,
        "help": {
            "text": f"{rule.description}\n\nWhat to do: {rule.remediation}",
            "markdown": f"{rule.description}\n\n**What to do:** {rule.remediation}\n\n"
            f"[Full description of {rule.rule_id}]({url})",
        },
        "defaultConfiguration": {"level": _LEVELS[rule.severity]},
        "properties": properties,
    }


def _result(finding: Finding) -> dict[str, object]:
    location = finding.location
    physical: dict[str, object] = {"artifactLocation": {"uri": _uri(location.path)}}
    if location.line is not None:
        physical["region"] = {"startLine": location.line}
    entry: dict[str, object] = {"physicalLocation": physical}
    inner = _inside(location)
    if inner:
        entry["logicalLocations"] = [{"fullyQualifiedName": inner}]
    result: dict[str, object] = {
        "ruleId": finding.rule_id,
        "ruleIndex": _RULE_INDEX[finding.rule_id],
        "level": _LEVELS[finding.severity],
        "message": {"text": _message(finding, inner)},
        "locations": [entry],
        "properties": {"severity": finding.severity, "evidence": finding.evidence},
    }
    if location.line is None:
        # With a line, GitHub's upload action computes this from the text around it. It
        # cannot do that for model files, and GitHub would report every upload anew.
        result["partialFingerprints"] = {"primaryLocationLineHash": _fingerprint(finding)}
    return result


def _inside(location: Location) -> str:
    """Where in the file: the member and byte offset, without the path."""
    offset = "" if location.offset is None else f"@{location.offset}"
    return f"{location.member or ''}{offset}"


def _message(finding: Finding, inner: str) -> str:
    text = f"{finding.severity}: {finding.message}" + (f" (at {inner})" if inner else "")
    # SARIF viewers turn "[text](target)" into a link, and the text quotes scanned files.
    return _LINK.sub("] ", text)


def _fingerprint(finding: Finding) -> str:
    """Identify a finding across versions of a file; offsets move, so they are left out."""
    parts = (finding.rule_id, finding.location.member or "", finding.message)
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _uri(path: str) -> str:
    """The path as a URI reference; bytes that are not valid UTF-8 are escaped too."""
    if Path(path).is_absolute():
        return "file://" + quote(os.fsencode(path))
    return quote(os.fsencode(Path(path).as_posix()))
