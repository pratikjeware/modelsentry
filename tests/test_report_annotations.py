"""Annotations of GitHub Actions: complete lines, and no commands from scanned files."""

from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.report.annotations import MAX_ANNOTATIONS, github_annotations


def result(*findings: Finding) -> ScanResult:
    return ScanResult("a.pkl", "pickle", findings)


def finding(severity: Severity, message: str = "m", path: str = "a.pkl") -> Finding:
    return Finding("MS-PKL-001", severity, message, Location(path, "data.pkl", 3))


def test_the_worst_findings_come_first_with_their_level() -> None:
    severities = (Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)
    lines = github_annotations([result(*map(finding, severities))]).splitlines()
    assert lines[0] == ("::error file=a.pkl,title=MS-PKL-001 (critical)::a.pkl:data.pkl@3: m")
    assert [line.split(" ")[0] for line in lines] == ["::error", "::warning", "::notice"]


def test_scanned_text_cannot_start_a_command_or_add_a_property() -> None:
    text = github_annotations(
        [result(finding(Severity.HIGH, "50%\r\n::warning::x", "a,line=1:\n::debug::\udcff"))]
    )
    assert text.count("\n") == 1
    assert "file=a%2Cline=1%3A%0A%3A%3Adebug%3A%3A\\udcff,title=" in text
    assert text.endswith("50%25%0D%0A::warning::x\n")


def test_the_number_is_limited_and_nothing_is_fine() -> None:
    many = result(*[finding(Severity.HIGH)] * (MAX_ANNOTATIONS + 1))
    assert github_annotations([many]).count("\n") == MAX_ANNOTATIONS
    assert github_annotations([result()]) == ""
