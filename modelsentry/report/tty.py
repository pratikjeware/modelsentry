"""Terminal output for ``modelsentry scan`` and ``modelsentry evaluate``."""

from collections.abc import Sequence

from rich.table import Table

from modelsentry.evaluate import Evaluation
from modelsentry.findings import ScanResult, Severity

_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def findings_table(results: Sequence[ScanResult]) -> Table:
    """One row per finding, plus one row per file without findings."""
    table = Table(title="ModelSentry scan")
    for column in ("Severity", "Rule", "Location", "Message"):
        table.add_column(column, overflow="fold")
    for result in results:
        shown = result.findings
        if not shown:
            table.add_row(
                "[green]ok[/green]", "", result.path, f"{result.artifact_format}: no findings"
            )
        for finding in shown:
            style = _STYLES[finding.severity]
            table.add_row(
                f"[{style}]{finding.severity}[/{style}]",
                finding.rule_id,
                str(finding.location),
                finding.message,
            )
    return table


def evaluation_table(evaluation: Evaluation) -> Table:
    """Recall and false-positive summary for ``modelsentry evaluate``."""
    table = Table(title="Corpus evaluation")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    detected = len(evaluation.in_scope_malicious) - len(evaluation.missed)
    table.add_row("In-scope malicious detected", f"{detected}/{len(evaluation.in_scope_malicious)}")
    table.add_row("Recall", f"{evaluation.recall:.1%}")
    table.add_row(
        "Benign with high/critical findings",
        f"{len(evaluation.false_positives)}/{len(evaluation.benign)}",
    )
    table.add_row("High/critical false-positive rate", f"{evaluation.false_positive_rate:.1%}")
    verdict = "[green]PASS[/green]" if evaluation.passed else "[red]FAIL[/red]"
    table.add_row("Gate", verdict)
    return table
