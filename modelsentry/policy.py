"""The policy file of a project (``--policy``, ADR 0017).

One YAML file holds what a team decides once: the severity that fails a check, the pickle
imports it accepts or bans, and the npm scopes it trusts. The lists for pickle imports are
validated by :mod:`modelsentry.models.policy` and **add** to the built-in ones unless
``replace_built_in`` is set, so a short file cannot switch off detection by accident.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from modelsentry.findings import Severity
from modelsentry.models.errors import PolicyError
from modelsentry.models.policy import (
    PicklePolicy,
    default_policy,
    pickle_policy,
    read_policy,
)

DEFAULT_FAIL_ON = Severity.HIGH
# An npm scope belongs to one account. PyPI has nothing like it, and a model file does not
# say who published it, so "npm" is the only registry here.
_SCOPE = re.compile(r"@[a-z0-9][a-z0-9._-]*")


@dataclass(frozen=True, slots=True)
class ProjectPolicy:
    """Parsed policy file.

    Attributes:
        pickle: Allow and deny lists for imports.
        fail_on: Findings of this severity or worse fail a check.
        trusted_scopes: npm scopes, such as ``"@acme"``, whose publisher is known.
    """

    pickle: PicklePolicy = field(default_factory=default_policy)
    fail_on: Severity = DEFAULT_FAIL_ON
    trusted_scopes: frozenset[str] = frozenset()


def load_project_policy(path: Path) -> ProjectPolicy:
    """Load and validate a policy file.

    Args:
        path: YAML policy file; the format is documented in ``docs/configuration.md``.

    Raises:
        PolicyError: If the file is missing, too large or invalid.
    """
    document = read_policy(path)
    source = str(path)
    fail_on = _severity(document.pop("fail_on", DEFAULT_FAIL_ON.value), source)
    scopes = _scopes(document.pop("trusted_publishers", {}), source)
    replace = document.pop("replace_built_in", False)
    if not isinstance(replace, bool):
        msg = f"{source}: 'replace_built_in' must be true or false"
        raise PolicyError(msg)
    own = pickle_policy(document, source)
    return ProjectPolicy(own if replace else default_policy().extended_by(own), fail_on, scopes)


def _severity(raw: object, source: str) -> Severity:
    valid = [severity.value for severity in Severity]
    if not isinstance(raw, str) or raw not in valid:
        msg = f"{source}: 'fail_on' must be one of {valid}"
        raise PolicyError(msg)
    return Severity(raw)


def _scopes(raw: object, source: str) -> frozenset[str]:
    if not isinstance(raw, dict) or set(raw) - {"npm"}:
        msg = f"{source}: 'trusted_publishers' must be a mapping with the key 'npm'"
        raise PolicyError(msg)
    scopes = raw.get("npm", [])
    if not isinstance(scopes, list) or not all(
        isinstance(scope, str) and _SCOPE.fullmatch(scope) for scope in scopes
    ):
        msg = f"{source}: 'trusted_publishers.npm' must be a list of scopes such as \"@acme\""
        raise PolicyError(msg)
    return frozenset(scopes)
