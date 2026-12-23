"""Tests for the chat template analyzer. Templates are parsed, never rendered."""

import pytest

from modelsentry.corpus.templates import BENIGN_TEMPLATES, CHATML, SSTI_TEMPLATES
from modelsentry.findings import Finding
from modelsentry.models import template_library
from modelsentry.models.jinja_scan import scan_template
from tests.scan_helpers import context, rule_ids


def scan(source: str) -> list[Finding]:
    return scan_template(source, context())


@pytest.mark.parametrize("source", BENIGN_TEMPLATES.values(), ids=BENIGN_TEMPLATES.keys())
def test_benign_templates_are_only_unknown(source: str) -> None:
    assert rule_ids(scan(source)) == ["MS-TPL-004"]


@pytest.mark.parametrize("gadget", SSTI_TEMPLATES.values(), ids=SSTI_TEMPLATES.keys())
def test_corpus_gadgets(gadget: str) -> None:
    assert "MS-TPL-001" in rule_ids(scan(CHATML + gadget))


@pytest.mark.parametrize(
    "source",
    [
        "{{ x.__class__ }}",
        "{{ x['__class__'] }}",
        "{{ x['\\x5f\\x5fclass\\x5f\\x5f'] }}",
        "{{ x['__cla' 'ss__'] }}",
        "{{ x['__cla' + 'ss__'] }}",
        "{{ x['__cla' ~ 'ss__'] }}",
        "{{ x['_' * 2 ~ 'class__'] }}",
        "{{ x[['__cla', 'ss__']|join] }}",
        "{{ x[('__cla', 'ss__')|join('')] }}",
        "{{ x['__ssalc__'[::-1]] }}",
        "{{ x['..__class__'[2:]] }}",
        "{{ x['__ssalc__'|reverse] }}",
        "{{ x['__CLASS__'|lower] }}",
        "{{ x['@@class@@'|replace('@', '_')] }}",
        "{% set a = '__cla' %}{% set b = a ~ 'ss__' %}{{ x[b] }}",
        "{% macro m() %}{{ x[b] }}{% endmacro %}{% set b = a ~ 'ss__' %}{% set a = '__cla' %}",
        "{% set ns = namespace() %}{% set ns.k = '__class__' %}{{ x[ns.k] }}",
        "{% set k %}__class__{% endset %}{{ x[k] }}",
        "{% set k = 'role' %}{% if y %}{% set k = '__class__' %}{% endif %}{{ x[k] }}",
        "{{ x|attr('__class__') }}",
        "{{ x|attr(name) }}",
        "{{ [x]|map(attribute='__class__')|list }}",
        "{{ [x]|map(attribute='a.__class__')|list }}",
        "{{ [x]|map('attr', '__class__')|list }}",
        "{{ '{0.__class__}'.format(x) }}",
        "{{ gen.gi_frame.f_globals }}",
        "{% generation %}{{ x.__class__ }}{% endgeneration %}",
    ],
)
def test_access_to_internals(source: str) -> None:
    assert "MS-TPL-001" in rule_ids(scan(source))


@pytest.mark.parametrize(
    "source",
    [
        "{{ x|attr('role') }}",
        "{{ messages[loop.index0 - 1]['role'] }}",
        "{{ x[y] }}{{ x[y ~ 'z'] }}{{ x['a' * n] }}",
        "{{ ['a', b]|join }}{{ ['a']|join(', ') }}{{ 'a'|replace('b', c) }}{{ 'a'|replace }}",
        "{{ 'abc'[n:] }}{{ 'abc'[-n:] }}{{ 'abc'[::0] }}{{ 'abc'|title }}",
        "{{ 'a' * 100000 }}{{ -1 }}",
        "Plain text may say __class__ and cycler.",
        "{% set config = {} %}{{ config }}",
        "{% macro m(request) %}{{ request.path }}{% endmacro %}",
        "{% set a, b = 'x', 'y' %}{{ a }}",
        "{% for m in messages %}{% if m %}{% continue %}{% endif %}{% endfor %}",
        "{{ x.y.z }}{{ f().g }}",
    ],
)
def test_ordinary_constructs_are_not_flagged(source: str) -> None:
    assert rule_ids(scan(source)) == ["MS-TPL-004"]


@pytest.mark.parametrize(
    ("source", "text"),
    [
        ("{{ lipsum() }}", "global 'lipsum'"),
        ("{{ self }}", "global 'self'"),
        ("{% include 'x' %}", "another template (include)"),
        ("{% extends 'x' %}", "another template (extends)"),
        ("{% import 'x' as y %}", "another template (import)"),
        ("{% from 'x' import y %}", "another template (fromimport)"),
    ],
)
def test_suspicious_constructs(source: str, text: str) -> None:
    (finding,) = scan(source)
    assert finding.rule_id == "MS-TPL-002"
    assert text in finding.message


def test_many_possible_values_are_not_combined() -> None:
    sets = "".join(f"{{% set k = '{i}' %}}" for i in range(5))
    assert rule_ids(scan(sets + "{{ k ~ k }}")) == ["MS-TPL-004"]


def test_endless_self_reference_terminates() -> None:
    assert rule_ids(scan("{% set k = 'a' %}{% set k = k ~ 'b' %}{{ x[k] }}")) == ["MS-TPL-004"]


def test_syntax_error() -> None:
    (finding,) = scan("{{ x }\n{% endfor %}")
    assert finding.rule_id == "MS-TPL-003"
    assert "(line" in finding.message


@pytest.mark.parametrize("source", ["{{ " + "(" * 5000 + "x" + ")" * 5000 + " }}"])
def test_deep_nesting_fails_closed(source: str) -> None:
    assert rule_ids(scan(source)) == ["MS-SCAN-001"]


def test_findings_name_line_and_offset_once() -> None:
    findings = scan_template("\n{{ x.__class__ }}\n{{ y.__class__ }}", context(), 40)
    (finding,) = findings
    assert finding.location.offset == 40
    assert finding.evidence == {"access": "__class__", "line": "2"}


def test_known_template_is_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    known = frozenset({template_library.template_hash(CHATML)})
    monkeypatch.setattr(template_library, "_known_hashes", lambda: known)
    assert scan(CHATML + "\r\n") == []
    assert rule_ids(scan(CHATML + "x")) == ["MS-TPL-004"]


def test_library_content() -> None:
    hashes = template_library._known_hashes()
    assert len(hashes) == 86
    assert all(len(h) == 64 for h in hashes)
