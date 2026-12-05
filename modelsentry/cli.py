"""Command-line interface (``modelsentry``).

Commands are thin: they parse options, call pure library functions and render the
result. Expected failures (:class:`~modelsentry.errors.ModelSentryError`) become a
logged, actionable message and exit code 1; usage errors exit with code 2.
"""

import logging
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from modelsentry import __version__
from modelsentry.config import LogLevel, Settings
from modelsentry.corpus.build import (
    MIN_PER_LABEL,
    CorpusSummary,
    build_corpus,
    catalogue_markdown,
    verify_corpus,
)
from modelsentry.corpus.catalogue import all_samples
from modelsentry.errors import ModelSentryError
from modelsentry.log import configure_logging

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
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """ModelSentry: find code execution in model files and poisoned MCP servers.

    Run `modelsentry COMMAND --help` for details and examples.
    """
    settings = Settings()
    if log_level is not None:
        settings.log_level = log_level
    if log_json is not None:
        settings.log_json = log_json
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


def _settings(ctx: typer.Context) -> Settings:
    settings = ctx.find_root().obj
    if not isinstance(settings, Settings):
        msg = "settings were not initialised by the root callback"
        raise TypeError(msg)
    return settings


def _fail(exc: ModelSentryError) -> NoReturn:
    logger.error("%s", exc)
    raise typer.Exit(code=1) from exc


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
