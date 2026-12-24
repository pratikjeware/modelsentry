"""Cross-check ModelSentry against other pickle scanners and report disagreements.

Three established tools are wrapped (README section 4, "Cross-check scanners"):

* **picklescan** (``picklescan --path FILE``; summary lines on stdout; exit 0 clean,
  1 dangerous globals, 2 error; checked against picklescan 1.0.5 ``cli.py``);
* **modelscan** (``modelscan scan -p FILE -r json -o OUT``; exit 0 clean, 1 issues,
  2 error, 3 no supported files; checked against modelscan 0.8.8 README);
* **fickling** (``fickling --check-safety --json-output OUT FILE``; ``severity`` from
  ``LIKELY_SAFE`` to ``OVERTLY_MALICIOUS``; checked against fickling 0.1.13
  ``analysis.py``).

The tools run as separate processes (never imported), so their dependencies stay
out of ModelSentry's environment; ``modelscan`` pins ``rich<15``, which conflicts
with ModelSentry's own pin. Each is a static analyzer that does not load the file.
Commands are configurable (for example ``["uvx", "picklescan==1.0.5"]``) and the
process runner is injected so the parsing logic is tested without the tools.
"""

import json
import re
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from modelsentry.findings import ScanResult, Severity
from modelsentry.models.errors import ExternalToolError


class Verdict(StrEnum):
    """Normalised outcome of one scanner on one file."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    NOT_SCANNED = "not-scanned"
    ERROR = "error"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ProcessOutput:
    """What a finished tool process produced.

    Attributes:
        returncode: Exit status.
        stdout: Captured standard output.
        stderr: Captured standard error.
    """

    returncode: int
    stdout: str
    stderr: str


type Runner = Callable[[Sequence[str], float], ProcessOutput]
"""Runs ``argv`` with a timeout in seconds; raises ``FileNotFoundError`` if missing."""


def run_process(argv: Sequence[str], timeout: float) -> ProcessOutput:
    """Default :data:`Runner`: run without a shell and capture text output."""
    completed = subprocess.run(
        list(argv),
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",  # File names in the output need not be UTF-8.
        timeout=timeout,
        check=False,
    )
    return ProcessOutput(completed.returncode, completed.stdout, completed.stderr)


@dataclass(frozen=True, slots=True)
class ToolResult:
    """One tool's verdict on one file.

    Attributes:
        tool: Tool name.
        verdict: Normalised verdict.
        detail: Short explanation (what the tool reported, or why it failed).
    """

    tool: str
    verdict: Verdict
    detail: str


_SUMMARY = re.compile(r"^(Dangerous|Suspicious) globals: (\d+)$", re.MULTILINE)
_FICKLING_MALICIOUS = frozenset({"LIKELY_UNSAFE", "LIKELY_OVERTLY_MALICIOUS", "OVERTLY_MALICIOUS"})
_FICKLING_SUSPICIOUS = frozenset({"POSSIBLY_UNSAFE", "SUSPICIOUS"})
_MODELSCAN_MALICIOUS = frozenset({"CRITICAL", "HIGH"})
_MODELSCAN_NO_SUPPORTED_FILES = 3
_DETAIL_CHARS = 160


def _first_line(text: str) -> str:
    stripped = text.strip()
    return stripped.splitlines()[0][:_DETAIL_CHARS] if stripped else "no output"


def interpret_picklescan(output: ProcessOutput, _workdir: Path) -> tuple[Verdict, str]:
    """Map picklescan's summary counts to a verdict."""
    counts = {kind: int(number) for kind, number in _SUMMARY.findall(output.stdout)}
    if "Dangerous" not in counts:
        raise ExternalToolError(_first_line(output.stdout + output.stderr))
    if counts["Dangerous"]:
        return Verdict.MALICIOUS, f"{counts['Dangerous']} dangerous global(s)"
    if counts.get("Suspicious"):
        return Verdict.SUSPICIOUS, f"{counts['Suspicious']} suspicious global(s)"
    if output.returncode != 0:
        raise ExternalToolError(_first_line(output.stdout + output.stderr))
    return Verdict.CLEAN, "no dangerous globals"


def interpret_modelscan(output: ProcessOutput, workdir: Path) -> tuple[Verdict, str]:
    """Map modelscan's JSON report to a verdict."""
    if output.returncode == _MODELSCAN_NO_SUPPORTED_FILES:
        return Verdict.NOT_SCANNED, "no supported files"
    report = _read_json(workdir / "modelscan.json", output)
    issues = _list_field(report, "issues")
    severities = {
        str(issue.get("severity", "")).upper() for issue in issues if isinstance(issue, dict)
    }
    if severities & _MODELSCAN_MALICIOUS:
        return Verdict.MALICIOUS, f"{len(issues)} issue(s): {', '.join(sorted(severities))}"
    if issues:
        return Verdict.SUSPICIOUS, f"{len(issues)} issue(s): {', '.join(sorted(severities))}"
    errors = _list_field(report, "errors")
    if errors:
        raise ExternalToolError(_first_line(json.dumps(errors[0])))
    return Verdict.CLEAN, "no issues"


def interpret_fickling(output: ProcessOutput, workdir: Path) -> tuple[Verdict, str]:
    """Map fickling's ``--check-safety`` JSON severity to a verdict."""
    report = _read_json(workdir / "fickling.json", output)
    severity = str(report.get("severity", ""))
    if severity in _FICKLING_MALICIOUS:
        return Verdict.MALICIOUS, severity
    if severity in _FICKLING_SUSPICIOUS:
        return Verdict.SUSPICIOUS, severity
    if severity == "LIKELY_SAFE":
        return Verdict.CLEAN, severity
    msg = f"unexpected fickling severity {severity!r}"
    raise ExternalToolError(msg)


def _list_field(report: dict[str, object], key: str) -> list[object]:
    value = report.get(key)
    return value if isinstance(value, list) else []


def _read_json(path: Path, output: ProcessOutput) -> dict[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        detail = _first_line(output.stdout + output.stderr)
        msg = f"no JSON report (exit {output.returncode}): {detail}"
        raise ExternalToolError(msg) from exc
    if not isinstance(document, dict):
        msg = "JSON report is not an object"
        raise ExternalToolError(msg)
    return document


@dataclass(frozen=True, slots=True)
class ExternalTool:
    """A wrapped scanner.

    Attributes:
        name: Tool name used in reports.
        command: Command prefix, e.g. ``("picklescan",)`` or ``("uvx", "picklescan==1.0.5")``.
        arguments: Builds the arguments after the prefix from ``(file, workdir)``.
        interpret: Turns the process output into a verdict, or raises
            :class:`ExternalToolError`.
    """

    name: str
    command: tuple[str, ...]
    arguments: Callable[[Path, Path], list[str]]
    interpret: Callable[[ProcessOutput, Path], tuple[Verdict, str]]

    def check(self, path: Path, runner: Runner, timeout: float) -> ToolResult:
        """Run the tool on ``path`` and normalise its verdict; never raises."""
        with tempfile.TemporaryDirectory(prefix="modelsentry-") as tmp:
            workdir = Path(tmp)
            argv = [*self.command, *self.arguments(path, workdir)]
            try:
                output = runner(argv, timeout)
                verdict, detail = self.interpret(output, workdir)
            except FileNotFoundError:
                return ToolResult(self.name, Verdict.UNAVAILABLE, f"{self.command[0]} not found")
            except subprocess.TimeoutExpired:
                return ToolResult(self.name, Verdict.ERROR, f"timed out after {timeout:g} s")
            except ExternalToolError as exc:
                return ToolResult(self.name, Verdict.ERROR, str(exc))
        return ToolResult(self.name, verdict, detail)


def default_tools(commands: dict[str, list[str]]) -> list[ExternalTool]:
    """The three wrapped tools with configured command prefixes.

    Args:
        commands: Tool name to command prefix; tools missing from the mapping use
            their bare executable name.
    """

    def prefix(name: str) -> tuple[str, ...]:
        return tuple(commands.get(name) or [name])

    return [
        ExternalTool(
            "picklescan",
            prefix("picklescan"),
            lambda p, _w: ["--path", str(p)],
            interpret_picklescan,
        ),
        ExternalTool(
            "modelscan",
            prefix("modelscan"),
            lambda p, w: ["scan", "-p", str(p), "-r", "json", "-o", str(w / "modelscan.json")],
            interpret_modelscan,
        ),
        ExternalTool(
            "fickling",
            prefix("fickling"),
            lambda p, w: ["--check-safety", "--json-output", str(w / "fickling.json"), str(p)],
            interpret_fickling,
        ),
    ]


def our_verdict(result: ScanResult) -> Verdict:
    """ModelSentry's verdict: high/critical is malicious, medium suspicious."""
    worst = result.max_severity
    if worst is not None and worst >= Severity.HIGH:
        return Verdict.MALICIOUS
    if worst is Severity.MEDIUM:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


@dataclass(frozen=True, slots=True)
class Comparison:
    """ModelSentry and every tool on one file.

    Attributes:
        path: The file.
        ours: ModelSentry's verdict.
        tools: Each tool's result, in tool order.
        expected: Ground-truth label (``malicious``/``benign``) when known.
    """

    path: str
    ours: Verdict
    tools: tuple[ToolResult, ...]
    expected: str | None = None

    def disagreements(self) -> tuple[ToolResult, ...]:
        """Tools whose flagged/not-flagged call differs from ModelSentry's, or that failed."""
        flagged = self.ours is Verdict.MALICIOUS
        return tuple(
            tool
            for tool in self.tools
            if tool.verdict in {Verdict.ERROR, Verdict.NOT_SCANNED}
            or (
                tool.verdict is not Verdict.UNAVAILABLE
                and (tool.verdict is Verdict.MALICIOUS) != flagged
            )
        )


def crosscheck(
    results: Sequence[ScanResult],
    tools: Sequence[ExternalTool],
    *,
    runner: Runner = run_process,
    timeout: float = 120.0,
    labels: dict[str, str] | None = None,
) -> list[Comparison]:
    """Run every tool on every scanned file and pair the verdicts with ModelSentry's.

    Args:
        results: ModelSentry results (their paths are passed to the tools).
        tools: Tools to run.
        runner: Process runner (injected for tests).
        timeout: Per-tool, per-file timeout in seconds.
        labels: Optional ground truth, path to ``malicious``/``benign``.
    """
    labels = labels or {}
    return [
        Comparison(
            result.path,
            our_verdict(result),
            tuple(tool.check(Path(result.path), runner, timeout) for tool in tools),
            labels.get(result.path),
        )
        for result in results
    ]
