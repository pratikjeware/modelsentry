"""Numbers for ``analysis.ipynb``, computed from the database of a sweep.

Nothing here returns the name of an artifact. A finding may be unreported or a false alarm,
so flagged artifacts only get a number, such as ``huggingface-3``. The database says which
artifact it stands for.
"""

from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import PurePosixPath

from modelsentry.findings import Severity
from sweep.hf_sweep import file_format
from sweep.store import Record, SavedFinding, Source, State

_NOT_WEIGHTS = ("optimizer", "rng_state", "scaler", "scheduler", "trainer_state", "training_args")
"""Names of files that training writes next to the weights. They are pickles as well."""
_LENGTH_RANGES = (0, 100, 250, 500, 1000, 2000)


@dataclass(frozen=True, slots=True)
class Flagged:
    """One artifact with findings, without its name.

    Attributes:
        alias: Source and position in the sample.
        severity: Worst severity.
        rule_ids: Rules that fired at that severity.
    """

    alias: str
    severity: Severity
    rule_ids: tuple[str, ...]


def done(records: Sequence[Record]) -> list[Record]:
    """The records that were examined."""
    return [record for record in records if record.state is State.DONE]


def weight_formats(record: Record) -> frozenset[str]:
    """Formats in which a model offers its weights, judged by file names.

    Example:
        >>> from sweep.store import Target
        >>> target = Target("m", "", {"files": ["model.safetensors", "training_args.bin"]})
        >>> weight_formats(Record(target, State.LISTED, {}, ""))
        frozenset({'safetensors'})
    """
    files = record.target.listing["files"]
    names = [PurePosixPath(file).name.lower() for file in files] if isinstance(files, list) else []
    weights = [name for name in names if not name.startswith(_NOT_WEIGHTS)]
    return frozenset(kind for name in weights if (kind := file_format(name)))


def adoption(records: Sequence[Record]) -> dict[str, int]:
    """How many models offer pickle weights, safetensors, both, or neither."""
    counts = dict.fromkeys(
        ("safetensors only", "both", "pickle only", "other formats only", "no weights"), 0
    )
    for record in records:
        formats = weight_formats(record)
        if {"pickle", "safetensors"} <= formats:
            counts["both"] += 1
        elif "safetensors" in formats:
            counts["safetensors only"] += 1
        elif "pickle" in formats:
            counts["pickle only"] += 1
        else:
            counts["other formats only" if formats else "no weights"] += 1
    return counts


def entries(records: Sequence[Record], fact: str) -> list[dict[str, object]]:
    """The entries of a list fact (``scanned`` or ``skipped``) of all records."""
    found: list[dict[str, object]] = []
    for record in records:
        value = record.facts.get(fact)
        found += value if isinstance(value, list) else []
    return found


def unknown_imports(findings: Sequence[SavedFinding]) -> Counter[str]:
    """Number of models that import from each package that is on neither policy list."""
    pairs = {
        (finding.name, finding.evidence["global"].partition(".")[0])
        for finding in findings
        if finding.rule_id == "MS-PKL-002" and "global" in finding.evidence
    }
    return Counter(package for _, package in pairs)


def flagged(
    source: Source, records: Sequence[Record], findings: Sequence[SavedFinding], at_least: Severity
) -> list[Flagged]:
    """Artifacts with a finding of some severity, worst first."""
    by_name: dict[str, list[SavedFinding]] = {}
    for finding in findings:
        by_name.setdefault(finding.name, []).append(finding)
    result: list[Flagged] = []
    for number, record in enumerate(records, start=1):
        found = by_name.get(record.target.name, [])
        worst = max((finding.severity for finding in found), default=None)
        if worst is not None and worst >= at_least:
            rules = sorted({finding.rule_id for finding in found if finding.severity is worst})
            result.append(Flagged(f"{source}-{number}", worst, tuple(rules)))
    return sorted(result, key=lambda item: -item.severity.rank)


def artifacts_per_rule(
    findings: Sequence[SavedFinding], severities: Collection[Severity] = tuple(Severity)
) -> Counter[str]:
    """Number of artifacts in which each rule fired."""
    pairs = {(f.name, f.rule_id) for f in findings if f.severity in severities}
    return Counter(rule_id for _, rule_id in pairs)


def steps(records: Sequence[Record]) -> dict[str, int]:
    """How far the scans of MCP servers came."""
    facts = [record.facts for record in records]
    return {
        "examined": len(facts),
        "found in its registry": sum(fact.get("package") == "found" for fact in facts),
        "installed": sum(fact.get("install") == "ok" for fact in facts),
        "source searched": sum(fact.get("source") == "ok" for fact in facts),
        "listed its tools": sum(fact.get("introspection") == "ok" for fact in facts),
    }


def description_lengths(records: Sequence[Record]) -> list[int]:
    """Lengths of all tool descriptions."""
    found: list[int] = []
    for record in records:
        lengths = record.facts.get("description_lengths")
        found += lengths if isinstance(lengths, list) else []
    return found


def histogram(lengths: Sequence[int]) -> dict[str, int]:
    """Number of descriptions per range of lengths; the last range is open.

    Example:
        >>> list(histogram([0, 99, 100, 9000]).items())[:2]
        [('0 to 99', 2), ('100 to 249', 1)]
    """
    counts = {
        f"{low:,} to {high - 1:,}": sum(low <= length < high for length in lengths)
        for low, high in pairwise(_LENGTH_RANGES)
    }
    counts[f"{_LENGTH_RANGES[-1]:,} or more"] = sum(n >= _LENGTH_RANGES[-1] for n in lengths)
    return counts


def readme_pins(records: Sequence[Record]) -> dict[str, int]:
    """What install instructions the READMEs of installed servers give."""
    counts = dict.fromkeys(
        ("only without a version", "both", "only with a version", "none found"), 0
    )
    for record in records:
        if record.facts.get("install") != "ok":
            continue
        pinned, unpinned = (
            bool(record.facts.get(fact)) for fact in ("readme_pinned", "readme_unpinned")
        )
        if pinned and unpinned:
            counts["both"] += 1
        elif unpinned:
            counts["only without a version"] += 1
        else:
            counts["only with a version" if pinned else "none found"] += 1
    return counts
