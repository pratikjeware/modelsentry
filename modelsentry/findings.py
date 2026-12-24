"""Finding data model shared by every analyzer and reporter.

A :class:`Finding` is one piece of evidence that an artifact is risky: which rule
fired (see :mod:`modelsentry.rules`), how severe it is, where in the file it was seen
and a human-readable explanation. Analyzers return findings; they never print,
decide exit codes or format output, which keeps them pure and easy to test.
"""

from dataclasses import dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    """How bad a finding is, ordered from ``info`` (lowest) to ``critical``.

    Example:
        >>> Severity.HIGH > Severity.MEDIUM
        True
        >>> max([Severity.LOW, Severity.CRITICAL])
        <Severity.CRITICAL: 'critical'>
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Position in the ordering: 0 for ``info`` up to 4 for ``critical``."""
        return _RANK[self]

    # ``str`` already defines every rich comparison alphabetically, so all four are
    # overridden (functools.total_ordering would keep the inherited ``str`` ones).
    def __lt__(self, other: object) -> bool:
        """Order by :attr:`rank` rather than alphabetically."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        """Order by :attr:`rank` rather than alphabetically."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        """Order by :attr:`rank` rather than alphabetically."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        """Order by :attr:`rank` rather than alphabetically."""
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


_RANK = {severity: index for index, severity in enumerate(Severity)}


@dataclass(frozen=True, slots=True)
class Location:
    """Where a finding was observed.

    Attributes:
        path: The scanned file as given by the user.
        member: Chain of inner streams, e.g. ``"archive/data.pkl"`` inside a zip or
            ``"gzip > pickle#2"``; ``None`` for the top-level stream.
        offset: Byte offset of the relevant opcode inside the innermost stream.
        line: Line of a text file, counted from 1.
    """

    path: str
    member: str | None = None
    offset: int | None = None
    line: int | None = None

    def __str__(self) -> str:
        """Render as ``path[:line][:member][@offset]``.

        Example:
            >>> str(Location("m.pt", "archive/data.pkl", 12))
            'm.pt:archive/data.pkl@12'
        """
        text = self.path
        if self.line is not None:
            text += f":{self.line}"
        if self.member:
            text += f":{self.member}"
        if self.offset is not None:
            text += f"@{self.offset}"
        return text


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule match.

    Attributes:
        rule_id: Stable rule identifier, e.g. ``"MS-PKL-001"``.
        severity: Severity of this occurrence (rules may vary it, e.g. per policy entry).
        message: One-line explanation that names the concrete evidence.
        location: Where the evidence was found.
        evidence: Machine-readable details (e.g. ``{"global": "os.system"}``).
    """

    rule_id: str
    severity: Severity
    message: str
    location: Location
    evidence: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Everything an analyzer found in one file.

    Attributes:
        path: The scanned file as given by the user.
        artifact_format: Detected format (see :class:`modelsentry.models.sniff.Kind`).
        findings: Findings in the order they were produced.
    """

    path: str
    artifact_format: str
    findings: tuple[Finding, ...]

    @property
    def max_severity(self) -> Severity | None:
        """Highest severity among the findings, or ``None`` when there are none."""
        return max((finding.severity for finding in self.findings), default=None)

    def at_or_above(self, threshold: Severity) -> tuple[Finding, ...]:
        """Findings whose severity is ``threshold`` or worse."""
        return tuple(f for f in self.findings if f.severity >= threshold)
