"""Every finding ID has a generated, current documentation page (A.6 gate)."""

from pathlib import Path

import yaml

from modelsentry.rules import RULES, RULES_BY_ID, index_page, rule_page

ROOT = Path(__file__).resolve().parents[1]
FINDINGS_DOCS = ROOT / "docs" / "reference" / "findings"
PACKAGE = ROOT / "modelsentry"


def test_rule_ids_are_unique_and_well_formed() -> None:
    assert len(RULES_BY_ID) == len(RULES)
    for rule in RULES:
        prefix, family, number = rule.rule_id.split("-")
        families = {
            "MS": {"PKL", "KER", "TPL", "ONNX", "ST", "YAR", "FMT", "SCAN"},
            "MCP": {"DESC", "PKG", "SRC", "PIN", "BEH"},
        }
        assert family in families[prefix]
        assert number.isdigit()
        assert len(number) == 3
        assert rule.summary
        assert rule.description
        assert rule.example
        assert rule.remediation
        assert rule.false_positives
        assert rule.references


def test_every_rule_page_is_generated_and_current() -> None:
    assert (FINDINGS_DOCS / "index.md").read_text(encoding="utf-8") == index_page()
    for rule in RULES:
        page = FINDINGS_DOCS / rule.doc_path
        assert page.read_text(encoding="utf-8") == rule_page(rule), (
            f"{page} is stale: run `modelsentry rules docs`"
        )
    expected = {"index.md", *(rule.doc_path for rule in RULES)}
    assert {p.name for p in FINDINGS_DOCS.glob("*.md")} == expected


def test_every_rule_page_is_in_the_mkdocs_nav() -> None:
    nav_text = yaml.safe_load(
        (ROOT / "mkdocs.yml").read_text(encoding="utf-8").replace("!!python/name:", "")
    )
    flat = repr(nav_text["nav"])
    for rule in RULES:
        assert f"reference/findings/{rule.doc_path}" in flat


def test_every_rule_used_in_code_is_catalogued() -> None:
    source = "".join(p.read_text(encoding="utf-8") for p in PACKAGE.rglob("*.py"))
    for rule in RULES:
        constant = next(
            name
            for name, value in vars(__import__("modelsentry.rules").rules).items()
            if value is rule
        )
        assert source.count(constant) >= 2, f"{rule.rule_id} is catalogued but never reported"
