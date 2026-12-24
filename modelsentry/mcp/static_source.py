"""Searches the source code of MCP servers with Semgrep (MCP-SRC-001 to 004).

Semgrep 1.188.0 parses the code and never runs it. It is started as a separate process, so
its large dependency tree stays out of ModelSentry. The options matter: by default Semgrep
obeys ``nosemgrep`` comments, ``.gitignore`` and ``.semgrepignore`` files, and a malicious
project could use each of them to hide its code. They are switched off here.
"""

import json
import subprocess
from collections.abc import Iterator, Sequence
from importlib import resources
from pathlib import Path

from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.mcp.errors import SourceScanError
from modelsentry.models.external import ProcessOutput, Runner, run_process
from modelsentry.models.text import shorten
from modelsentry.rules import RULES_BY_ID, SCAN_LIMIT

MAX_FILE_BYTES = 5_000_000
_FILE_TIMEOUT_SECONDS = 30
# Semgrep also lists oversized files it would never analyse, such as images.
_SOURCE_SUFFIXES = (
    ".js", ".jsx", ".cjs", ".mjs", ".ts", ".tsx", ".cts", ".mts", ".py", ".pyi",
)  # fmt: skip
_OPTIONS = (
    "scan",
    "--metrics=off",
    "--disable-version-check",
    "--disable-nosem",
    "--no-git-ignore",
    "--x-ignore-semgrepignore-files",
    f"--max-target-bytes={MAX_FILE_BYTES}",
    f"--timeout={_FILE_TIMEOUT_SECONDS}",
    "--timeout-threshold=0",
    "--json",
    "--verbose",  # lists skipped files in the report
)


def scan_source(
    directory: Path, command: Sequence[str], timeout: float, runner: Runner = run_process
) -> ScanResult:
    """Search one server's source code.

    Args:
        directory: Root of the source code.
        command: Command prefix that starts Semgrep.
        timeout: Seconds for the whole directory.
        runner: Process runner (injected for tests).

    Returns:
        One finding per match, and ``MS-SCAN-001`` for every file that was not searched.

    Raises:
        SourceScanError: Semgrep is missing, timed out or failed.
    """
    with resources.as_file(resources.files("modelsentry.mcp").joinpath("semgrep")) as rules:
        # An absolute path cannot be mistaken for an option.
        argv = [*command, *_OPTIONS, "--config", str(rules), str(directory.resolve())]
        try:
            output = runner(argv, timeout)
        except FileNotFoundError as exc:
            msg = f"{command[0]} not found: install Semgrep or set MODELSENTRY_SEMGREP_COMMAND"
            raise SourceScanError(msg) from exc
        except subprocess.TimeoutExpired as exc:
            msg = f"Semgrep did not finish {directory} within {timeout:g} seconds"
            raise SourceScanError(msg) from exc
    report = _parse(output)
    findings = (*_matches(report, directory), *_not_searched(report, directory))
    return ScanResult(str(directory), "mcp-source", findings)


def _parse(output: ProcessOutput) -> dict[str, object]:
    try:
        report = json.loads(output.stdout)
    except ValueError:
        report = None
    if output.returncode != 0 or not isinstance(report, dict):
        lines = output.stderr.strip().splitlines() or ["no output"]
        msg = f"Semgrep failed (exit {output.returncode}): {shorten(lines[-1])}"
        raise SourceScanError(msg)
    return report


def _matches(report: dict[str, object], directory: Path) -> Iterator[Finding]:
    for result in _objects(report.get("results")):
        extra = _object(result.get("extra"))
        rule = RULES_BY_ID[str(_object(extra.get("metadata")).get("finding"))]
        name = _relative(result.get("path"), directory)
        start = _object(result.get("start")).get("line")
        line = start if isinstance(start, int) else None
        message = f"{name} line {line}: {extra.get('message')}"
        evidence = {"file": name, "line": str(line)}
        location = Location(str(directory / name), line=line)
        yield Finding(rule.rule_id, rule.severity, message, location, evidence)


def _not_searched(report: dict[str, object], directory: Path) -> Iterator[Finding]:
    """Files Semgrep skipped or gave up on: an incomplete scan must not look clean."""
    reasons: dict[str, tuple[str, Severity]] = {}
    for skipped in _objects(_object(report.get("paths")).get("skipped")):
        name = _relative(skipped.get("path"), directory)
        if name.lower().endswith(_SOURCE_SUFFIXES):
            reasons[name] = f"skipped ({skipped.get('reason')})", Severity.HIGH
    for error in _objects(report.get("errors")):
        name = _relative(error.get("path"), directory)
        kind = error.get("type")
        if isinstance(kind, list) and kind[:1] == ["PartialParsing"]:
            # Common in harmless code that is newer than Semgrep's grammar.
            reasons[name] = "searched except for lines that could not be parsed", Severity.LOW
        else:
            reasons[name] = f"not fully searched ({shorten(str(kind))})", Severity.HIGH
    for name, (reason, severity) in reasons.items():
        message = f"{name} was {reason}"
        yield Finding(SCAN_LIMIT.rule_id, severity, message, Location(str(directory / name)))


def _relative(path: object, directory: Path) -> str:
    root = f"{directory.resolve()}/"
    return shorten(str(path or "unknown file").removeprefix(root))


def _object(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _objects(value: object) -> list[dict[str, object]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
