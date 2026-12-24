"""Scans the pickle files of public Hugging Face models.

Two steps, so that the sample is fixed before anything is downloaded:

* ``list`` asks the Hub for models and stores their file names;
* ``scan`` downloads their pickle-based files one at a time, scans and deletes them.

Files are analysed as in ``modelsentry scan``: never loaded, never executed. All requests go
through ``huggingface_hub`` 2.8.0, which waits as long as the Hub's rate limit asks for. It
uses ``HF_TOKEN`` if that is set, which raises the limit.
"""

import logging
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, Protocol

import httpx2
import typer
from huggingface_hub import HfApi, ModelInfo, hf_hub_download

from modelsentry.config import LogLevel
from modelsentry.findings import Finding
from modelsentry.log import configure_logging
from modelsentry.models.limits import MIB
from modelsentry.models.scanner import Scanner
from sweep.store import (
    DEFAULT_DATABASE,
    Outcome,
    Source,
    SweepError,
    Target,
    TargetError,
    exit_on_error,
    open_store,
    sample,
    work_through,
)

logger = logging.getLogger("modelsentry.sweep.hf")

FORMATS = {
    **dict.fromkeys(
        (".bin", ".ckpt", ".dill", ".joblib", ".npy", ".npz", ".pickle", ".pkl", ".pt", ".pth"),
        "pickle",
    ),
    ".safetensors": "safetensors",
    ".gguf": "gguf",
    ".onnx": "onnx",
    ".h5": "keras",
    ".keras": "keras",
}
"""File formats by suffix. The scanner looks at the content; this only selects downloads."""
MAX_LISTED_FILES = 1000
_HUB_ERRORS = (OSError, httpx2.HTTPError)
"""What huggingface_hub raises: its own errors derive from these."""


class Sort(StrEnum):
    """Which models come first."""

    DOWNLOADS = "downloads"
    LIKES = "likes"
    MODIFIED = "modified"


_SORT_KEYS: dict[Sort, Literal["downloads", "likes", "last_modified"]] = {
    Sort.DOWNLOADS: "downloads",
    Sort.LIKES: "likes",
    Sort.MODIFIED: "last_modified",
}


@dataclass(frozen=True, slots=True)
class Caps:
    """Limits per model.

    Attributes:
        file_bytes: Larger files are not downloaded.
        files: At most so many files are downloaded.
    """

    file_bytes: int = 500 * MIB
    files: int = 20


class Hub(Protocol):
    """The parts of the Hugging Face Hub that are used; tests replace it."""

    def models(self, sort: Sort, limit: int) -> Iterable[ModelInfo]:
        """The first ``limit`` models in descending order of ``sort``."""

    def size(self, repo: str, path: str, revision: str) -> int | None:
        """Size of a file in bytes, if the Hub knows it."""

    def download(self, repo: str, path: str, revision: str, directory: Path) -> Path:
        """Save a file below ``directory``."""


class PublicHub:
    """The real Hub."""

    def models(self, sort: Sort, limit: int) -> Iterable[ModelInfo]:
        """See :class:`Hub`."""
        return HfApi().list_models(
            sort=_SORT_KEYS[sort],
            limit=limit,
            expand=["downloads", "gated", "lastModified", "sha", "siblings"],
        )

    def size(self, repo: str, path: str, revision: str) -> int | None:
        """See :class:`Hub`."""
        return hf_hub_download(repo, path, revision=revision, dry_run=True).file_size

    def download(self, repo: str, path: str, revision: str, directory: Path) -> Path:
        """See :class:`Hub`."""
        return Path(hf_hub_download(repo, path, revision=revision, cache_dir=directory))


def file_format(path: str) -> str | None:
    """Format that a file name stands for.

    Example:
        >>> file_format("model/pytorch_model.BIN"), file_format("README.md")
        ('pickle', None)
    """
    return FORMATS.get(PurePosixPath(path).suffix.lower())


def list_targets(hub: Hub, sort: Sort, limit: int) -> list[Target]:
    """Ask for models and keep the names of their model files.

    Raises:
        SweepError: The Hub gave no complete answer.
    """
    try:
        return [_target(model) for model in hub.models(sort, limit)]
    except _HUB_ERRORS as exc:
        msg = f"cannot list models: {exc}"
        raise SweepError(msg) from exc


def _target(model: ModelInfo) -> Target:
    paths = [file.rfilename for file in model.siblings or []]
    files = sorted((path for path in paths if file_format(path)), key=_depth_first)
    listing: dict[str, object] = {
        "downloads": model.downloads,
        "modified": model.last_modified.isoformat() if model.last_modified else None,
        "gated": bool(model.gated),
        "files": files[:MAX_LISTED_FILES],
        "file_count": len(files),
    }
    return Target(model.id, model.sha or "", listing)


def _depth_first(path: str) -> tuple[int, str]:
    """Files at the top come first: they are what most loaders open."""
    return path.count("/"), path


def scan_model(target: Target, hub: Hub, scanner: Scanner, caps: Caps) -> Outcome:
    """Download, scan and delete the pickle-based files of one model.

    Returns:
        The findings, and as facts which files were scanned and why others were not.

    Raises:
        TargetError: The Hub did not deliver a file.
    """
    files = target.listing["files"]
    paths = [p for p in files if file_format(p) == "pickle"] if isinstance(files, list) else []
    scanned: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    findings: list[Finding] = []
    if target.listing["gated"]:
        skipped = [{"path": path, "reason": "gated"} for path in paths]
        paths = []
    for number, path in enumerate(paths):
        if number >= caps.files:
            skipped.append({"path": path, "reason": "too many files"})
            continue
        try:
            size = hub.size(target.name, path, target.version)
            if size is None or size > caps.file_bytes:
                reason = "unknown size" if size is None else "too large"
                skipped.append({"path": path, "size": size, "reason": reason})
                continue
            label, found = _scan_file(target, path, hub, scanner)
        except _HUB_ERRORS as exc:
            msg = f"{path}: {exc}"
            raise TargetError(msg) from exc
        scanned.append({"path": path, "size": size, "format": label})
        findings += found
    return Outcome({"scanned": scanned, "skipped": skipped}, findings)


def _scan_file(target: Target, path: str, hub: Hub, scanner: Scanner) -> tuple[str, list[Finding]]:
    with tempfile.TemporaryDirectory(prefix="modelsentry-sweep-") as directory:
        local = hub.download(target.name, path, target.version, Path(directory))
        result = scanner.scan_file(local)
    # The report must name the file in the repository, not its temporary copy.
    return result.artifact_format, [
        replace(finding, location=replace(finding.location, path=path))
        for finding in result.findings
    ]


app = typer.Typer(help="Sweep of public Hugging Face models.", no_args_is_help=True)
_Database = Annotated[Path, typer.Option("--db", help="Database of the sweep.")]


@app.callback()
def main() -> None:
    """Collect a sample of public models and scan their pickle files."""
    configure_logging(LogLevel.INFO, json_output=False)


@app.command("list")
def list_command(
    limit: Annotated[int, typer.Option(min=1, help="Models to add to the sample.")],
    sort: Annotated[Sort, typer.Option(help="Which models come first.")] = Sort.DOWNLOADS,
    pool: Annotated[
        int | None,
        typer.Option(min=1, help="Draw the sample at random from so many models, not the first."),
    ] = None,
    seed: Annotated[int, typer.Option(help="Changes the random choice.")] = 0,
    db: _Database = DEFAULT_DATABASE,
) -> None:
    """Choose models and store their file names. Nothing is downloaded.

    Usage example: python -m sweep.hf_sweep list --limit 2000 --pool 20000
    """
    with exit_on_error(), open_store(db) as store:
        targets = list_targets(PublicHub(), sort, max(pool or limit, limit))
        chosen = sample(targets, limit, seed) if pool else targets
        logger.info("%d new model(s) in %s", store.add(Source.HUGGING_FACE, chosen), db)


@app.command("scan")
def scan_command(
    limit: Annotated[int | None, typer.Option(min=1, help="Stop after so many models.")] = None,
    max_file_mib: Annotated[int, typer.Option(min=1, help="Skip larger files.")] = 500,
    max_files: Annotated[int, typer.Option(min=1, help="Files to scan per model.")] = 20,
    db: _Database = DEFAULT_DATABASE,
) -> None:
    """Scan the models that are not done yet. Can be interrupted and started again.

    Exits with code 1 if a model could not be examined; the next run tries it again.

    Usage example: python -m sweep.hf_sweep scan --limit 20 --max-file-mib 100
    """
    scanner, hub, caps = Scanner(), PublicHub(), Caps(max_file_mib * MIB, max_files)

    def examine(target: Target) -> Outcome:
        return scan_model(target, hub, scanner, caps)

    with exit_on_error(), open_store(db) as store:
        failed = work_through(store, Source.HUGGING_FACE, examine, limit)
    if failed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
