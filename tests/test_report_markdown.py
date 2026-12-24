"""Markdown report of findings: complete, and not steerable by scanned files."""

from modelsentry.findings import Finding, Location, ScanResult, Severity
from modelsentry.report.markdown import MAX_ROWS, findings_markdown


def finding(message: str = "m", severity: Severity = Severity.HIGH) -> Finding:
    return Finding("MS-PKL-001", severity, message, Location("a.pkl"))


def test_no_findings() -> None:
    text = findings_markdown([ScanResult("a.pkl", "pickle", ())])
    assert "Checked: 1. Findings: none." in text
    assert "|" not in text


def test_the_worst_finding_comes_first() -> None:
    findings = (finding("mild", Severity.LOW), finding("bad", Severity.CRITICAL))
    text = findings_markdown([ScanResult("a.pkl", "pickle", findings)])
    assert "1 critical, 1 low" in text
    assert text.index("bad") < text.index("mild")
    assert "docs/reference/findings/MS-PKL-001.md" in text


def test_scanned_text_stays_inside_its_code_span() -> None:
    message = "x`` <img src=y> | [a](http://b)\n# heading \udcff"
    text = findings_markdown([ScanResult("a.pkl", "pickle", (finding(message),))])
    row = text.splitlines()[-1]
    assert "``` x`` <img src=y> \\| [a](http://b) # heading \\udcff ```" in row
    assert text.encode("utf-8")


def test_long_reports_say_what_is_missing() -> None:
    findings = tuple(finding(str(i)) for i in range(MAX_ROWS + 3))
    text = findings_markdown([ScanResult("a.pkl", "pickle", findings)])
    assert "3 more findings are not shown." in text
