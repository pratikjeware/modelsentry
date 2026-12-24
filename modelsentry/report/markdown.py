"""Markdown reports: findings, and the cross-check disagreement report."""

import re
from collections import Counter
from collections.abc import Sequence

from modelsentry.findings import ScanResult, Severity
from modelsentry.models.external import Comparison, Verdict
from modelsentry.models.text import printable
from modelsentry.rules import RULES_BY_ID, rule_url

MAX_ROWS = 500
"""Rows of the findings table; GitHub cuts off job summaries above 1 MiB."""
_BACKTICKS = re.compile(r"`+")


def findings_markdown(results: Sequence[ScanResult]) -> str:
    """Render findings for a pull request comment or a job summary, the worst first.

    Args:
        results: Results in scan order.

    Returns:
        Markdown text ending with a newline.
    """
    findings = sorted(
        (finding for result in results for finding in result.findings),
        key=lambda finding: finding.severity.rank,
        reverse=True,
    )
    counts = Counter(finding.severity for finding in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(Severity) if counts[s])
    lines = [
        "# ModelSentry report",
        "",
        f"Checked: {len(results)}. Findings: {summary or 'none'}.",
    ]
    if findings:
        lines += ["", "| Severity | Rule | Location | Message |", "|---|---|---|---|"]
        lines += [
            f"| {f.severity} | [{f.rule_id}]({rule_url(RULES_BY_ID[f.rule_id])}) "
            f"| {_literal(str(f.location))} | {_literal(f.message)} |"
            for f in findings[:MAX_ROWS]
        ]
    if len(findings) > MAX_ROWS:
        lines += ["", f"{len(findings) - MAX_ROWS} more findings are not shown."]
    return "\n".join(lines) + "\n"


def _literal(text: str) -> str:
    """A code span for a table cell.

    The text quotes scanned files. In a code span it cannot add links, images, HTML or
    mentions, provided the span has more backticks around it than any run inside.
    """
    line = " ".join(printable(text).split())
    longest = max((len(run) for run in _BACKTICKS.findall(line)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {_cell(line)} {fence}"


def crosscheck_markdown(
    comparisons: Sequence[Comparison], tool_names: Sequence[str], root: str | None = None
) -> str:
    """Render the agreement matrix and every disagreement.

    Args:
        comparisons: Results of :func:`modelsentry.models.external.crosscheck`.
        tool_names: Tools in column order.
        root: Directory prefix to strip from file paths (e.g. the corpus root).

    Returns:
        Markdown text ending with a newline.
    """
    lines = [
        "# Cross-check: ModelSentry vs other pickle scanners",
        "",
        f"{len(comparisons)} files. A tool *agrees* when it flags a file as malicious "
        "exactly when ModelSentry does (high or critical finding); errors and "
        "unsupported files count as disagreements.",
        "",
        "## Agreement matrix",
        "",
        "| Tool | Both flag | Both clear | Only ModelSentry flags | Only tool flags "
        "| Error / not scanned | Unavailable |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    lines.extend(_matrix_row(name, comparisons) for name in tool_names)
    if any(c.expected for c in comparisons):
        lines += ["", "## Ground truth (labelled files)", ""]
        lines += ["| Scanner | Malicious flagged | Benign flagged |", "|---|---:|---:|"]
        lines.append(_truth_row("modelsentry", [(c.expected, c.ours) for c in comparisons]))
        for index, name in enumerate(tool_names):
            pairs = [(c.expected, c.tools[index].verdict) for c in comparisons]
            lines.append(_truth_row(name, pairs))
    lines += ["", "## Disagreements", ""]
    rows = [
        f"| `{_display(c.path, root)}` | {c.expected or '-'} | {c.ours} | {t.tool} | {t.verdict} "
        f"| {_cell(t.detail)} |"
        for c in comparisons
        for t in c.disagreements()
    ]
    if rows:
        lines += [
            "| File | Label | ModelSentry | Tool | Tool verdict | Tool detail |",
            "|---|---|---|---|---|---|",
            *rows,
        ]
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def _matrix_row(name: str, comparisons: Sequence[Comparison]) -> str:
    counts: Counter[str] = Counter()
    for comparison in comparisons:
        tool = next(t for t in comparison.tools if t.tool == name)
        ours = comparison.ours is Verdict.MALICIOUS
        if tool.verdict is Verdict.UNAVAILABLE:
            counts["unavailable"] += 1
        elif tool.verdict in {Verdict.ERROR, Verdict.NOT_SCANNED}:
            counts["error"] += 1
        else:
            theirs = tool.verdict is Verdict.MALICIOUS
            counts[f"{ours}-{theirs}"] += 1
    cells = ("True-True", "False-False", "True-False", "False-True", "error", "unavailable")
    return f"| {name} | " + " | ".join(str(counts[c]) for c in cells) + " |"


def _truth_row(name: str, pairs: Sequence[tuple[str | None, Verdict]]) -> str:
    malicious = [v for label, v in pairs if label == "malicious"]
    benign = [v for label, v in pairs if label == "benign"]
    flagged_mal = sum(v is Verdict.MALICIOUS for v in malicious)
    flagged_ben = sum(v is Verdict.MALICIOUS for v in benign)
    return f"| {name} | {flagged_mal}/{len(malicious)} | {flagged_ben}/{len(benign)} |"


def _display(path: str, root: str | None) -> str:
    prefix = f"{root.rstrip('/')}/" if root else None
    return path.removeprefix(prefix) if prefix else path


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")
