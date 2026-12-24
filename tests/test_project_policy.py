"""The policy file: it extends the built-in lists and rejects what it does not know."""

from pathlib import Path

import pytest

from modelsentry.findings import Severity
from modelsentry.models.errors import PolicyError
from modelsentry.models.policy import Verdict, default_policy
from modelsentry.policy import ProjectPolicy, load_project_policy


def load(tmp_path: Path, text: str) -> ProjectPolicy:
    path = tmp_path / "policy.yaml"
    path.write_text(f"version: 1\n{text}", encoding="utf-8")
    return load_project_policy(path)


def test_an_empty_policy_is_the_built_in_one(tmp_path: Path) -> None:
    policy = load(tmp_path, "")
    assert policy == ProjectPolicy(default_policy(), Severity.HIGH, frozenset())


def test_own_entries_add_to_the_built_in_lists(tmp_path: Path) -> None:
    policy = load(
        tmp_path,
        "fail_on: medium\n"
        "allow: [{module: acme.models, names: [Net]}, {module: os, names: [system]}]\n"
        "deny: [{module: acme.legacy, names: '*', severity: high}]\n"
        "trusted_publishers: {npm: ['@acme']}\n",
    )
    assert policy.fail_on is Severity.MEDIUM
    assert policy.trusted_scopes == {"@acme"}
    assert policy.pickle.classify("acme.models", "Net").verdict is Verdict.ALLOW
    assert policy.pickle.classify("acme.legacy", "x").severity is Severity.HIGH
    assert policy.pickle.classify("collections", "OrderedDict").verdict is Verdict.ALLOW
    # Deny wins, so the entry for os.system has no effect.
    assert policy.pickle.classify("os", "system").verdict is Verdict.DENY
    assert default_policy().classify("acme.models", "Net").verdict is Verdict.UNKNOWN


def test_the_built_in_lists_can_be_replaced(tmp_path: Path) -> None:
    text = "replace_built_in: true\nallow: [{module: os, names: [system]}]\n"
    policy = load(tmp_path, text).pickle
    assert policy.classify("os", "system").verdict is Verdict.ALLOW
    assert policy.classify("collections", "OrderedDict").verdict is Verdict.UNKNOWN


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("fail_on: severe\n", "fail_on"),
        ("fail_on: [high]\n", "fail_on"),
        ("replace_built_in: 'yes'\n", "replace_built_in"),
        ("trusted_publishers: ['@acme']\n", "trusted_publishers"),
        ("trusted_publishers: {pypi: [acme]}\n", "trusted_publishers"),
        ("trusted_publishers: {npm: '@acme'}\n", "trusted_publishers.npm"),
        ("trusted_publishers: {npm: [acme]}\n", "trusted_publishers.npm"),
        ("trusted_publishers: {npm: ['@acme/tool']}\n", "trusted_publishers.npm"),
        ("failon: high\n", "unknown top-level keys"),
        ("3: high\n", "unknown top-level keys"),
    ],
)
def test_mistakes_are_errors(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        load(tmp_path, text)
