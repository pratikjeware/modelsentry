"""Scan what changed in a git repository: model files and MCP configurations (ADR 0017).

This is the check of the GitHub Action. Models are recognised by their content, because the
author of a change chooses the file names. MCP configurations are recognised by the names
under which clients look for them, because elsewhere they have no effect.
"""

import subprocess
from collections.abc import Collection, Iterable, Iterator
from pathlib import Path

from modelsentry.errors import ModelSentryError
from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.mcp.config_parse import load_config
from modelsentry.mcp.errors import McpConfigError
from modelsentry.mcp.package_rules import audit_config
from modelsentry.models.external import Runner, run_process
from modelsentry.models.scanner import Scanner, is_analysed, iter_files
from modelsentry.models.sniff import Kind
from modelsentry.models.text import shorten
from modelsentry.rules import SCAN_UNREADABLE

GIT_TIMEOUT_SECONDS = 120.0
# Claude Code, Cursor and VS Code, Claude Desktop, Windsurf (documentation of the clients,
# checked 2026-12-23 for ADR 0008; Windsurf 2026-12-24).
CONFIG_NAMES = frozenset(
    {".mcp.json", "mcp.json", ".claude.json", "claude_desktop_config.json", "mcp_config.json"}
)

_MODEL_SUFFIXES = frozenset(
    {".bin", ".ckpt", ".gguf", ".h5", ".hdf5", ".joblib", ".keras", ".npy", ".npz", ".onnx"}
    | {".pb", ".pickle", ".pkl", ".pt", ".pt2", ".pth", ".safetensors"}
)


class ChangesError(ModelSentryError):
    """git could not say what changed."""


def changed_files(base: str, runner: Runner = run_process) -> list[Path]:
    """Files below the working directory that differ from a commit.

    Args:
        base: Commit, branch or tree to compare the working tree with.
        runner: Runs git (injected in tests).

    Returns:
        Paths relative to the working directory, without deleted files and symbolic links.
        A changed submodule is one path, its directory.

    Raises:
        ChangesError: git is missing, too slow, or does not know ``base``.
    """
    argv = ["git", "diff", "--name-only", "-z", "--relative", "--no-renames", "--no-ext-diff"]
    # .gitmodules could ask git to keep quiet about changed submodules.
    argv += ["--diff-filter=d", "--ignore-submodules=none", "--end-of-options", base, "--"]
    try:
        output = runner(argv, GIT_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"cannot run git: {exc}"
        raise ChangesError(msg) from exc
    if output.returncode != 0:
        lines = output.stderr.strip().splitlines() or ["no output"]
        msg = f"git cannot compare with {shorten(base)}: {shorten(lines[0])}"
        raise ChangesError(msg)
    paths = [Path(name) for name in output.stdout.split("\0") if name]
    # The target of a link is checked when it changes itself; following the link could leave
    # the repository.
    return [path for path in paths if not path.is_symlink()]


def scan_changes(
    paths: Iterable[Path], scanner: Scanner, trusted_scopes: Collection[str] = frozenset()
) -> tuple[list[ScanResult], int]:
    """Scan changed files.

    Args:
        paths: Result of :func:`changed_files`.
        scanner: Scanner for model files.
        trusted_scopes: See :func:`modelsentry.mcp.package_rules.audit_config`.

    Returns:
        Results for models and MCP configurations, and the number of other files.
    """
    results: list[ScanResult] = []
    others = 0
    for path in paths:
        if path.is_dir() and not any(path.iterdir()):
            message = "submodule is not checked out, so its files were not checked"
            results.append(ScanResult(str(path), "submodule", (_unchecked(path, message),)))
        for file in iter_files([path]):
            found = [*_scan_file(file, scanner, trusted_scopes)]
            results += found
            others += not found
    return results, others


def _scan_file(path: Path, scanner: Scanner, trusted: Collection[str]) -> Iterator[ScanResult]:
    result = scanner.scan_file(path)
    if _is_model(path, result):
        yield result
    if path.name.casefold() in CONFIG_NAMES:
        yield _audit(path, trusted)


def _is_model(path: Path, result: ScanResult) -> bool:
    """Whether to report on the file.

    Installation guides and scripts contain commands such as "curl ... | sh" that match YARA
    rules written for models. In a file of unknown format they count only if its name says
    that it is a model.
    """
    if result.artifact_format == Kind.UNKNOWN and is_analysed(result):
        unreadable = any(f.rule_id == SCAN_UNREADABLE.rule_id for f in result.findings)
        return unreadable or path.suffix.casefold() in _MODEL_SUFFIXES
    return is_analysed(result)


def _audit(path: Path, trusted: Collection[str]) -> ScanResult:
    """Check a configuration; whatever was not understood is a finding, not a clean result."""
    try:
        config = load_config(path)
    except McpConfigError as exc:
        return ScanResult(str(path), "mcp-config", (_unchecked(path, shorten(str(exc))),))
    problems = [_unchecked(path, shorten(problem)) for problem in config.problems]
    findings = audit_config(config, trusted_scopes=trusted)
    return ScanResult(str(path), "mcp-config", (*findings, *problems))


def _unchecked(path: Path, message: str) -> Finding:
    return Finding(SCAN_UNREADABLE.rule_id, Severity.HIGH, message, Location(str(path)))
