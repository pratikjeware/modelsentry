"""Command-line interface (``modelsentry``).

Commands are thin: they parse options, call pure library functions and render the
result. Exit codes:

* ``corpus`` commands: 0 success, 1 expected failure (message logged), 2 usage error;
* ``mcp list``: 0 success, 1 some entries could not be understood, 2 usage error or not
  an MCP configuration;
* ``bom``, ``mcp introspect`` and ``mcp pin``: 0 success, 2 failure or usage error;
* ``scan``, ``scan-changes``, ``mcp audit``, ``mcp check``, ``mcp source``, ``mcp monitor``,
  ``mcp verify``, ``evaluate`` and ``crosscheck``: 0 clean / gate passed, 1 findings at or
  above ``--fail-on`` / gate failed / something was not checked, 2 usage or
  configuration error (for example an invalid policy file).
"""

import json
import logging
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import httpx2
import typer
from rich.console import Console
from rich.table import Table

from modelsentry import __version__
from modelsentry.changes import changed_files, scan_changes
from modelsentry.config import EnvironmentSettings, LogLevel, Settings
from modelsentry.corpus.build import (
    MIN_PER_LABEL,
    CorpusSummary,
    build_corpus,
    catalogue_markdown,
    verify_corpus,
)
from modelsentry.corpus.catalogue import all_samples
from modelsentry.errors import ModelSentryError
from modelsentry.evaluate import PICKLE_FORMATS, Evaluation, evaluate_corpus
from modelsentry.findings import Finding, ScanResult, Severity
from modelsentry.log import configure_logging
from modelsentry.mcp.config_parse import McpConfig, load_config
from modelsentry.mcp.definitions import ServerDefinitions, load_capture
from modelsentry.mcp.introspect import introspect
from modelsentry.mcp.monitor import Limits, monitor
from modelsentry.mcp.package_rules import Lookups, audit_config
from modelsentry.mcp.pins import PinStore, compare
from modelsentry.mcp.registry import TIMEOUT_SECONDS, HttpRegistry
from modelsentry.mcp.sandbox import sandboxed
from modelsentry.mcp.shadowing import analyse_servers
from modelsentry.mcp.static_source import scan_source
from modelsentry.models.external import crosscheck, default_tools
from modelsentry.models.provenance import describe
from modelsentry.models.scanner import Scanner, is_analysed
from modelsentry.models.text import shorten
from modelsentry.policy import ProjectPolicy, load_project_policy
from modelsentry.report.annotations import github_annotations
from modelsentry.report.cyclonedx import models_bom
from modelsentry.report.json_out import scan_json
from modelsentry.report.markdown import crosscheck_markdown, findings_markdown
from modelsentry.report.sarif import scan_sarif
from modelsentry.report.tty import evaluation_table, findings_table, servers_table
from modelsentry.rules import RULES, index_page, rule_page

logger = logging.getLogger(__name__)

app = typer.Typer(
    name="modelsentry",
    help="Supply-chain security scanner for AI model artifacts and MCP servers.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
corpus_app = typer.Typer(
    help="Generate and verify the safe, labelled sample corpus.",
    no_args_is_help=True,
)
app.add_typer(corpus_app, name="corpus")
rules_app = typer.Typer(
    help="List finding rules and generate their reference pages.", no_args_is_help=True
)
app.add_typer(rules_app, name="rules")
mcp_app = typer.Typer(
    help="Inspect MCP client configurations and server definitions.", no_args_is_help=True
)
app.add_typer(mcp_app, name="mcp")

_CONFIG_ERROR = 2
_CHANGES = "scan-changes"
_PICKLE_FAMILY = frozenset({"pickle", "torch-zip", "npz", "numpy", "tar"})
_ExistingPaths = Annotated[
    list[Path], typer.Argument(exists=True, help="Files or directories to scan.")
]


class OutputFormat(StrEnum):
    """Report formats of every command that reports findings."""

    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"


_RENDERERS = {
    OutputFormat.JSON: scan_json,
    OutputFormat.SARIF: scan_sarif,
    OutputFormat.MARKDOWN: findings_markdown,
}

_Configs = Annotated[
    list[Path], typer.Argument(exists=True, dir_okay=False, help="Client configuration files.")
]
_Source = Annotated[
    Path, typer.Argument(exists=True, file_okay=False, help="Source code of the server.")
]
_Command = Annotated[list[str], typer.Argument(help="Command that starts the server, after `--`.")]
_Captures = Annotated[
    list[Path],
    typer.Argument(exists=True, dir_okay=False, help="JSON files with server definitions."),
]
_Format = Annotated[OutputFormat, typer.Option("--format", help="Report format.")]
_Output = Annotated[Path | None, typer.Option(help="Write the report to this file.")]
_FailOn = Annotated[
    Severity | None,
    typer.Option(
        help="Exit with code 1 if any finding is at least this severe. "
        "Default: fail_on of the policy, or high."
    ),
]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"modelsentry {__version__}")
        raise typer.Exit


@app.callback()
def main(
    ctx: typer.Context,
    log_level: Annotated[
        LogLevel | None,
        typer.Option(help="Minimum log level. Default: MODELSENTRY_LOG_LEVEL or INFO."),
    ] = None,
    log_json: Annotated[
        bool | None,
        typer.Option("--log-json/--no-log-json", help="Emit structured JSON logs on stderr."),
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option(help="Policy file (YAML). Default: MODELSENTRY_PICKLE_POLICY or built-in."),
    ] = None,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """ModelSentry: find code execution in model files and poisoned MCP servers.

    Run `modelsentry COMMAND --help` for details and examples.
    """
    settings = EnvironmentSettings() if ctx.invoked_subcommand == _CHANGES else Settings()
    if log_level is not None:
        settings.log_level = log_level
    if log_json is not None:
        settings.log_json = log_json
    if policy is not None:
        settings.pickle_policy = policy
    configure_logging(settings.log_level, json_output=settings.log_json)
    ctx.obj = settings


@corpus_app.command("build")
def corpus_build(
    ctx: typer.Context,
    out: Annotated[
        Path | None,
        typer.Option(help="Output directory. Default: MODELSENTRY_CORPUS_DIR or corpus/generated."),
    ] = None,
    force: Annotated[bool, typer.Option(help="Write into a non-empty directory.")] = False,
) -> None:
    """Generate every corpus artifact and labels.csv.

    Nothing is downloaded or executed: artifacts are assembled byte by byte.

    Usage example: modelsentry corpus build --out corpus/generated --force
    """
    out_dir = out or _settings(ctx).corpus_dir
    try:
        rows = build_corpus(all_samples(), out_dir, force=force)
    except ModelSentryError as exc:
        _fail(exc)
    _print_summary(CorpusSummary.from_rows(rows), f"Built {len(rows)} artifacts in {out_dir}")


@corpus_app.command("verify")
def corpus_verify(
    ctx: typer.Context,
    directory: Annotated[
        Path | None,
        typer.Option("--dir", help="Corpus directory. Default: MODELSENTRY_CORPUS_DIR."),
    ] = None,
    min_per_label: Annotated[
        int,
        typer.Option(min=0, help="Minimum artifacts required per label."),
    ] = MIN_PER_LABEL,
) -> None:
    """Check a generated corpus against its labels.csv (hashes, sizes, counts).

    Exits with code 1 and lists every problem if verification fails.

    Usage example: modelsentry corpus verify --dir corpus/generated
    """
    corpus_dir = directory or _settings(ctx).corpus_dir
    try:
        summary = verify_corpus(corpus_dir, min_per_label=min_per_label)
    except ModelSentryError as exc:
        _fail(exc)
    _print_summary(summary, f"Corpus in {corpus_dir} verified")


@corpus_app.command("catalogue")
def corpus_catalogue(
    output: Annotated[
        Path | None,
        typer.Option(help="Write to this file instead of stdout."),
    ] = None,
) -> None:
    """Print the Markdown catalogue of every corpus sample.

    Usage example: modelsentry corpus catalogue --output docs/reference/corpus.md
    """
    text = catalogue_markdown(all_samples())
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


@app.command("scan")
def scan(
    ctx: typer.Context,
    paths: _ExistingPaths,
    output_format: _Format = OutputFormat.TABLE,
    output: _Output = None,
    fail_on: _FailOn = None,
) -> None:
    """Scan model files for code execution and unsafe references.

    Supports pickle, PyTorch, joblib, NumPy, Keras (.keras, .h5), GGUF, ONNX and
    safetensors. Files are analysed statically: nothing is loaded, unpickled,
    rendered or executed.
    Directories are scanned recursively.

    Usage example: modelsentry scan model.pt --fail-on high --format sarif --output report.sarif
    """
    _report(_scanner(ctx).scan_paths(paths), output_format, output, _threshold(ctx, fail_on))


@app.command(_CHANGES)
def scan_changes_command(
    ctx: typer.Context,
    base: Annotated[str, typer.Argument(help="Commit or branch to compare with.")],
    sarif: Annotated[Path | None, typer.Option(help="Also write a SARIF report here.")] = None,
    summary: Annotated[
        Path | None, typer.Option(help="Also append a Markdown report to this file.")
    ] = None,
    annotations: Annotated[
        Path | None,
        typer.Option(help="Also write the worst findings as GitHub workflow commands here."),
    ] = None,
    fail_on: _FailOn = None,
) -> None:
    """Scan the model files and MCP configurations that changed in a git repository.

    Compares the working tree below the current directory with BASE. Models are recognised by
    content, MCP configurations by name (.mcp.json, mcp.json and similar). Nothing is
    loaded, started or downloaded, and a .env file is not read, because it may be part of the
    change. The GitHub Action runs this command.

    Usage example: modelsentry scan-changes origin/main --sarif report.sarif
    """
    threshold = _threshold(ctx, fail_on)
    try:
        paths = changed_files(base)
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    results, others = scan_changes(paths, _scanner(ctx), _policy(ctx).trusted_scopes)
    logger.info("checked %d file(s), %d other file(s) changed", len(results), others)
    if sarif:
        _write(scan_sarif(results), sarif)
    if summary:
        with summary.open("a", encoding="utf-8") as handle:
            handle.write(findings_markdown(results))
    if annotations:
        _write(github_annotations(results), annotations)
    _report(results, OutputFormat.TABLE, None, threshold)


@app.command("bom")
def bom(
    ctx: typer.Context,
    paths: _ExistingPaths,
    source: Annotated[
        str | None, typer.Option(help="Address the files were obtained from, for example a URL.")
    ] = None,
    output: _Output = None,
) -> None:
    """Write an AI bill of materials (CycloneDX 1.6) of model files.

    Lists every model file with its hash, format, findings and the licence declared in the
    README.md next to it. Files that are not models are left out. Findings do not change the
    exit code: use `modelsentry scan` as the gate.

    Usage example: modelsentry bom models/ --source https://example.com/m --output bom.json
    """
    # A file can be named twice, directly and through its directory.
    results = {result.path: result for result in _scanner(ctx).scan_paths(paths)}
    models = [result for result in results.values() if is_analysed(result)]
    logger.info("%d model file(s), %d other file(s)", len(models), len(results) - len(models))
    try:
        provenance = {result.path: describe(Path(result.path)) for result in models}
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    _write(models_bom(models, provenance, source), output)


@app.command("evaluate")
def evaluate(
    ctx: typer.Context,
    directory: Annotated[
        Path | None,
        typer.Option("--dir", help="Corpus directory. Default: MODELSENTRY_CORPUS_DIR."),
    ] = None,
) -> None:
    """Score the scanner against the labelled corpus.

    Passes (exit 0) when every malicious sample is detected at its expected severity and
    no benign sample has a high or critical finding. Missed samples and false positives
    are listed.

    Usage example: modelsentry evaluate --dir corpus/generated
    """
    corpus_dir = directory or _settings(ctx).corpus_dir
    scanner = _scanner(ctx)
    try:
        evaluation = evaluate_corpus(corpus_dir, scanner)
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    _report_evaluation(evaluation)
    if not evaluation.passed:
        raise typer.Exit(code=1)


@app.command("crosscheck")
def crosscheck_command(
    ctx: typer.Context,
    paths: Annotated[
        list[Path] | None, typer.Argument(exists=True, help="Files or directories.")
    ] = None,
    corpus: Annotated[
        Path | None,
        typer.Option(help="Cross-check the pickle-format samples of a labelled corpus."),
    ] = None,
    tool: Annotated[
        list[str] | None,
        typer.Option(
            help="Tool to run (repeatable): picklescan, modelscan, fickling. Default: all."
        ),
    ] = None,
    output: Annotated[Path | None, typer.Option(help="Write the Markdown report here.")] = None,
) -> None:
    """Compare ModelSentry with picklescan, modelscan and fickling.

    Runs each tool as a separate process (configure commands with
    MODELSENTRY_PICKLESCAN_COMMAND etc.) on every pickle-format file and prints an
    agreement matrix plus every disagreement as Markdown. Exits with code 1 if a
    tool disagrees with ModelSentry.

    Usage example: modelsentry crosscheck --corpus corpus/generated --output crosscheck.md
    """
    settings = _settings(ctx)
    tools = [t for t in default_tools(settings.tool_commands()) if not tool or t.name in tool]
    if tool and len(tools) != len(set(tool)):
        msg = "choose from picklescan, modelscan, fickling"
        raise typer.BadParameter(msg, param_hint="--tool")
    scanner = _scanner(ctx)
    results, labels = _crosscheck_inputs(scanner, paths or [], corpus)
    comparisons = crosscheck(results, tools, timeout=settings.crosscheck_timeout, labels=labels)
    root = str(corpus.resolve()) if corpus else None
    _write(crosscheck_markdown(comparisons, [t.name for t in tools], root), output)
    if any(c.disagreements() for c in comparisons):
        raise typer.Exit(code=1)


def _crosscheck_inputs(
    scanner: Scanner, paths: list[Path], corpus: Path | None
) -> tuple[list[ScanResult], dict[str, str]]:
    labels: dict[str, str] = {}
    if corpus is not None:
        try:
            evaluation = evaluate_corpus(corpus, scanner, PICKLE_FORMATS)
        except ModelSentryError as exc:
            _fail(exc, _CONFIG_ERROR)
        selected = [o for o in evaluation.outcomes if o.artifact_format in PICKLE_FORMATS]
        labels = {o.result.path: str(o.label) for o in selected}
        return [o.result for o in selected], labels
    results = scanner.scan_paths(paths)
    kept = [
        r
        for r in results
        if r.artifact_format in _PICKLE_FAMILY or r.artifact_format.endswith("-compressed")
    ]
    if len(kept) < len(results):
        logger.info("skipped %d file(s) that are not pickle-based", len(results) - len(kept))
    return kept, labels


@mcp_app.command("list")
def mcp_list(configs: _Configs) -> None:
    """List the servers that MCP client configurations start or connect to.

    Reads the formats of Claude Desktop, Claude Code, Cursor and VS Code. Nothing is
    started or contacted. Values of environment variables and headers are not shown;
    arguments and URLs are printed in full.

    Usage example: modelsentry mcp list .mcp.json ~/.cursor/mcp.json
    """
    loaded = _load_configs(configs)
    Console().print(servers_table(loaded))
    if _log_problems(loaded):
        raise typer.Exit(code=1)


@mcp_app.command("audit")
def mcp_audit(
    ctx: typer.Context,
    configs: _Configs,
    online: Annotated[
        bool,
        typer.Option(
            "--online", help="Also look packages up in npm, PyPI and OSV (sends their names)."
        ),
    ] = False,
    output_format: _Format = OutputFormat.TABLE,
    output: _Output = None,
    fail_on: _FailOn = None,
) -> None:
    """Check the packages that MCP client configurations run.

    Reports packages without a fixed version and names that look like a well-known MCP
    package. With --online, also reports known vulnerabilities, install scripts, missing
    and very new packages. Nothing is installed or started.

    Usage example: modelsentry mcp audit .mcp.json --online --fail-on medium
    """
    trusted = _policy(ctx).trusted_scopes
    loaded = _load_configs(configs)
    with httpx2.Client(timeout=TIMEOUT_SECONDS) as client:
        lookups = Lookups(HttpRegistry(client), datetime.now(UTC)) if online else None
        results = [
            ScanResult(config.path, "mcp-config", tuple(audit_config(config, lookups, trusted)))
            for config in loaded
        ]
    failures = lookups.failures if lookups else []
    for failure in failures:
        logger.error("%s", failure)
    # What was not understood or not looked up was not checked, so the audit cannot pass.
    incomplete = _log_problems(loaded) or bool(failures)
    _report(results, output_format, output, _threshold(ctx, fail_on))
    if incomplete:
        raise typer.Exit(code=1)


@mcp_app.command("check")
def mcp_check(
    ctx: typer.Context,
    captures: _Captures,
    output_format: _Format = OutputFormat.TABLE,
    output: _Output = None,
    fail_on: _FailOn = None,
) -> None:
    """Check the tool definitions of MCP servers for hidden instructions.

    Reads saved `tools/list` results and captures of `modelsentry mcp introspect`. All
    servers are also compared with each other. Nothing is started or contacted.

    Usage example: modelsentry mcp check tools.json --fail-on medium
    """
    loaded = _load_captures(captures)
    results: list[ScanResult] = []
    for index, path in enumerate(captures):
        connected = [server for other in loaded[:index] + loaded[index + 1 :] for server in other]
        findings = analyse_servers(loaded[index], str(path), connected)
        results.append(ScanResult(str(path), "mcp-definitions", tuple(findings)))
    _report(results, output_format, output, _threshold(ctx, fail_on))


@mcp_app.command("introspect")
def mcp_introspect(
    ctx: typer.Context,
    source: _Source,
    command: _Command,
    name: Annotated[
        str | None, typer.Option("--name", help="Server name; default: the directory's name.")
    ] = None,
    image: Annotated[
        str | None, typer.Option("--image", help="Docker image with the server's runtime.")
    ] = None,
) -> None:
    """Start an MCP server in a sandbox and print what it offers as JSON.

    The server runs in Docker without network access and sees only its own directory,
    read-only at /server. Its dependencies must be in that directory or in the image. No
    tool is called. Check the result with `modelsentry mcp check`.

    Usage example: modelsentry mcp introspect ./my-server -- python server.py > my-server.json
    """
    settings = _settings(ctx)
    try:
        with sandboxed(source, command, image or settings.sandbox_image) as argv:
            server = introspect(argv, name or source.resolve().name, settings.introspect_timeout)
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    typer.echo(json.dumps({"servers": [server]}, indent=2))


@mcp_app.command("monitor")
def mcp_monitor(
    ctx: typer.Context,
    source: _Source,
    command: _Command,
    output_format: _Format = OutputFormat.TABLE,
    fail_on: _FailOn = None,
) -> None:
    """Run an MCP server in a sandbox, call its tools and report what it does.

    The server gets the same sandbox as in `mcp introspect`, with worthless copies of secret
    files as bait. Every tool is called once with made-up arguments. Reported are secrets it
    opens, connections it attempts, shells it starts and files it writes. Needs the image of
    Dockerfile.sandbox (see the documentation) or MODELSENTRY_MONITOR_IMAGE.

    Usage example: modelsentry mcp monitor ./my-server -- python server.py
    """
    settings = _settings(ctx)
    limits = Limits(tool=settings.tool_timeout, run=settings.monitor_timeout)
    try:
        seen = monitor(source, command, settings.monitor_image, limits)
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    logger.info("called %d tool(s)", seen.called)
    if seen.refused:
        names = shorten(", ".join(seen.refused))
        logger.warning("%d tool(s) gave an error or no answer: %s", len(seen.refused), names)
    for problem in seen.problems:
        logger.error("%s", problem)
    _report(
        [ScanResult(str(source), "mcp-behaviour", tuple(seen.findings))],
        output_format,
        None,
        _threshold(ctx, fail_on),
    )
    if seen.problems:
        raise typer.Exit(code=1)


@mcp_app.command("pin")
def mcp_pin(ctx: typer.Context, captures: _Captures) -> None:
    """Remember what MCP servers offer now, as the approved version.

    Reads captures of `modelsentry mcp introspect` and replaces earlier pins of the same
    server names. Check the captures first: a pin says that you accept them as they are.
    MODELSENTRY_PIN_STORE sets the database file.

    Usage example: modelsentry mcp pin my-server.json
    """
    servers = [server for capture in _load_captures(captures) for server in capture]
    path = _settings(ctx).pin_store
    try:
        PinStore(path).save(servers, datetime.now(UTC))
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    logger.info("pinned %d server(s) in %s", len(servers), path)


@mcp_app.command("verify")
def mcp_verify(
    ctx: typer.Context,
    captures: _Captures,
    output_format: _Format = OutputFormat.TABLE,
    output: _Output = None,
    fail_on: _FailOn = None,
) -> None:
    """Report what MCP servers changed since they were pinned.

    Reads new captures of `modelsentry mcp introspect` and compares them with the pins. A
    server without a pin is an error, because it was not compared.

    Usage example: modelsentry mcp verify my-server.json --fail-on medium
    """
    pins = PinStore(_settings(ctx).pin_store)
    results: list[ScanResult] = []
    missing: list[str] = []
    try:
        for path, servers in zip(captures, _load_captures(captures), strict=True):
            findings: list[Finding] = []
            for server in servers:
                pin = pins.load(server.name)
                if pin is None:
                    missing.append(f"{path}: server {shorten(server.name)} is not pinned")
                else:
                    findings += compare(server, pin, str(path))
            results.append(ScanResult(str(path), "mcp-definitions", tuple(findings)))
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    for problem in missing:
        logger.error("%s", problem)
    _report(results, output_format, output, _threshold(ctx, fail_on))
    if missing:
        raise typer.Exit(code=1)


@mcp_app.command("source")
def mcp_source(
    ctx: typer.Context,
    directories: Annotated[
        list[Path], typer.Argument(exists=True, file_okay=False, help="Source code of servers.")
    ],
    output_format: _Format = OutputFormat.TABLE,
    output: _Output = None,
    fail_on: _FailOn = None,
) -> None:
    """Search the source code of MCP servers for dangerous patterns.

    Runs Semgrep with built-in rules for JavaScript, TypeScript and Python. The code is
    parsed, never executed. Set MODELSENTRY_SEMGREP_COMMAND to choose the Semgrep to run.

    Usage example: modelsentry mcp source ./my-server --fail-on medium
    """
    settings = _settings(ctx)
    try:
        results = [
            scan_source(path, settings.semgrep_command, settings.semgrep_timeout)
            for path in directories
        ]
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)
    _report(results, output_format, output, _threshold(ctx, fail_on))


@rules_app.command("list")
def rules_list() -> None:
    """List every finding rule with its default severity.

    Usage example: modelsentry rules list
    """
    table = Table(title="Finding rules")
    for column in ("ID", "Default severity", "Title"):
        table.add_column(column)
    for rule in RULES:
        table.add_row(rule.rule_id, str(rule.severity), rule.title)
    Console().print(table)


@rules_app.command("docs")
def rules_docs(
    out_dir: Annotated[Path, typer.Option(help="Directory for the generated pages.")] = Path(
        "docs/reference/findings"
    ),
) -> None:
    """Generate one Markdown reference page per rule plus an index.

    Usage example: modelsentry rules docs --out-dir docs/reference/findings
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.md").write_text(index_page(), encoding="utf-8")
    for rule in RULES:
        (out_dir / rule.doc_path).write_text(rule_page(rule), encoding="utf-8")


def _settings(ctx: typer.Context) -> Settings:
    settings = ctx.find_root().obj
    if not isinstance(settings, Settings):
        msg = "settings were not initialised by the root callback"
        raise TypeError(msg)
    return settings


def _fail(exc: ModelSentryError, code: int = 1) -> NoReturn:
    logger.error("%s", exc)
    raise typer.Exit(code=code) from exc


def _load_configs(paths: list[Path]) -> list[McpConfig]:
    try:
        return [load_config(path) for path in paths]
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)


def _load_captures(paths: list[Path]) -> list[tuple[ServerDefinitions, ...]]:
    try:
        return [load_capture(path) for path in paths]
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)


def _log_problems(configs: list[McpConfig]) -> bool:
    """Log every entry that could not be understood; return whether there were any."""
    problems = [f"{config.path}: {problem}" for config in configs for problem in config.problems]
    for problem in problems:
        logger.error("%s", problem)
    return bool(problems)


def _report(
    results: list[ScanResult], output_format: OutputFormat, output: Path | None, fail_on: Severity
) -> None:
    """Write a findings report and exit with code 1 if a finding reaches ``fail_on``."""
    to_text = _RENDERERS.get(output_format)
    if to_text:
        _write(to_text(results), output)
    elif output is None:
        Console().print(findings_table(results))
    else:
        with output.open("w", encoding="utf-8") as handle:
            Console(file=handle, width=200).print(findings_table(results))
    failing = sum(len(result.at_or_above(fail_on)) for result in results)
    if failing:
        logger.warning("%d finding(s) at or above %s", failing, fail_on)
        raise typer.Exit(code=1)


def _policy(ctx: typer.Context) -> ProjectPolicy:
    path = _settings(ctx).pickle_policy
    try:
        return load_project_policy(path) if path else ProjectPolicy()
    except ModelSentryError as exc:
        _fail(exc, _CONFIG_ERROR)


def _threshold(ctx: typer.Context, fail_on: Severity | None) -> Severity:
    return fail_on or _policy(ctx).fail_on


def _scanner(ctx: typer.Context) -> Scanner:
    return Scanner(_policy(ctx).pickle, _settings(ctx).scan_limits())


def _write(text: str, output: Path | None) -> None:
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


def _report_evaluation(evaluation: Evaluation) -> None:
    Console().print(evaluation_table(evaluation))
    for outcome in evaluation.missed:
        logger.error(
            "missed %s (%s): %s", outcome.sample_id, outcome.artifact_format, outcome.result.path
        )
    for outcome in evaluation.false_positives:
        logger.error("false positive %s: %s", outcome.sample_id, outcome.result.path)


def _print_summary(summary: CorpusSummary, title: str) -> None:
    table = Table(title=title)
    table.add_column("Label")
    table.add_column("Format")
    table.add_column("Artifacts", justify="right")
    for (label, artifact_format), count in summary.by_format.items():
        table.add_row(str(label), str(artifact_format), str(count))
    for label, count in summary.by_label.items():
        table.add_row(f"[bold]{label}[/bold]", "[bold]total[/bold]", f"[bold]{count}[/bold]")
    Console().print(table)
