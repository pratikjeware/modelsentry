"""Terminal output for ``modelsentry scan``, ``evaluate`` and ``mcp list``."""

import shlex
from collections.abc import Sequence

from rich.table import Table
from rich.text import Text

from modelsentry.evaluate import Evaluation
from modelsentry.findings import ScanResult, Severity
from modelsentry.mcp.config_parse import McpConfig, McpServer
from modelsentry.models.text import printable, shorten

_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_MAX_CELL = 2000


def findings_table(results: Sequence[ScanResult]) -> Table:
    """One row per finding, plus one row per file without findings."""
    table = Table(title="ModelSentry scan")
    for column in ("Severity", "Rule", "Location", "Message"):
        table.add_column(column, overflow="fold")
    for result in results:
        shown = result.findings
        if not shown:
            table.add_row(
                "[green]ok[/green]",
                "",
                Text(printable(result.path)),
                f"{result.artifact_format}: no findings",
            )
        for finding in shown:
            style = _STYLES[finding.severity]
            table.add_row(
                f"[{style}]{finding.severity}[/{style}]",
                finding.rule_id,
                # Text: both quote the scanned file, which must not be read as rich markup.
                Text(printable(str(finding.location))),
                Text(printable(finding.message)),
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


def servers_table(configs: Sequence[McpConfig]) -> Table:
    """One row per MCP server; environment and header values are left out."""
    table = Table(title="MCP servers")
    for column in ("Config", "Section", "Server", "Transport", "Target", "Variables, headers"):
        table.add_column(column, overflow="fold")
    for config in configs:
        for server in config.servers:
            cells = (
                config.path,
                server.section,
                server.name,
                str(server.transport),
                _target(server),
                ", ".join([*server.env, *server.headers]),
            )
            # Text: names come from the file and must not be read as rich markup.
            table.add_row(*(Text(shorten(cell, _MAX_CELL)) for cell in cells))
    return table


def _target(server: McpServer) -> str:
    """Everything the entry runs or connects to, whichever transport it declares."""
    parts = []
    if server.command:
        parts.append(shlex.join([server.command, *server.args]))
    if server.url:
        parts.append(server.url)
    if server.headers_helper:
        parts.append(f"headersHelper: {server.headers_helper}")
    return " | ".join(parts)
