"""Allow/deny policy for globals imported by pickle streams.

The policy is a YAML file (default: ``policies/pickle.yaml`` next to this module;
format documented in its header and in ``docs/configuration.md``). It is parsed with
``yaml.safe_load`` and validated strictly, because a custom policy is user input and
a silently ignored typo would weaken detection.

Classification mirrors how ``pickle`` itself resolves a global (CPython 3.12
``pickle._Unpickler.find_class``): Python 2 names are mapped through
``_compat_pickle`` (``__builtin__`` to ``builtins``, ``commands`` to ``subprocess``,
...), and dotted names (protocol 4+) are resolved attribute by attribute. Every
candidate spelling is classified and the most severe verdict wins.
"""

import _compat_pickle
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cache
from importlib import resources
from pathlib import Path

import yaml

from modelsentry.findings import Severity
from modelsentry.models.errors import PolicyError

MAX_POLICY_BYTES = 1024 * 1024
_WILDCARD = "*"
_POLICY_VERSION = 1
_DENY_SEVERITIES = frozenset({Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL})


class Verdict(StrEnum):
    """Outcome of classifying one global."""

    ALLOW = "allow"
    UNKNOWN = "unknown"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class Classification:
    """Result of :meth:`PicklePolicy.classify`.

    Attributes:
        verdict: Allow, unknown or deny.
        severity: Severity of a deny verdict (``None`` otherwise).
        matched: The ``module.name`` spelling that produced the verdict.
    """

    verdict: Verdict
    severity: Severity | None
    matched: str


@dataclass(frozen=True)
class PicklePolicy:
    """Parsed policy.

    Attributes:
        deny_modules: Modules (and their submodules) whose every name is denied.
        deny_names: Exact ``(module, name)`` pairs that are denied.
        allow_modules: Modules whose every name is allowed (submodules excluded).
        allow_names: Exact ``(module, name)`` pairs that are allowed.
    """

    deny_modules: dict[str, Severity] = field(default_factory=dict)
    deny_names: dict[tuple[str, str], Severity] = field(default_factory=dict)
    allow_modules: frozenset[str] = frozenset()
    allow_names: frozenset[tuple[str, str]] = frozenset()

    def classify(self, module: str, name: str) -> Classification:
        """Classify the global ``module.name``.

        Args:
            module: Module part as written in the pickle.
            name: Attribute part as written in the pickle (may be dotted).

        Returns:
            The most severe classification over every spelling ``pickle`` could resolve.

        Example:
            >>> policy = default_policy()
            >>> policy.classify("__builtin__", "exec").verdict
            <Verdict.DENY: 'deny'>
            >>> policy.classify("collections", "OrderedDict").verdict
            <Verdict.ALLOW: 'allow'>
        """
        primary = python3_spellings(module, name)
        denied = [
            Classification(Verdict.DENY, severity, f"{m}.{n}")
            for m, n in primary + _traversals(module, name)
            if (severity := self._denied(m, n)) is not None
        ]
        if denied:
            return max(denied, key=lambda item: item.severity.rank if item.severity else 0)
        for m, n in primary:
            if (m, n) in self.allow_names or (m in self.allow_modules and "." not in n):
                return Classification(Verdict.ALLOW, None, f"{m}.{n}")
        return Classification(Verdict.UNKNOWN, None, f"{module}.{name}")

    def extended_by(self, other: "PicklePolicy") -> "PicklePolicy":
        """This policy plus the entries of ``other``, whose severities win.

        Deny still wins over allow, so ``other`` cannot allow what this policy denies.
        """
        return PicklePolicy(
            self.deny_modules | other.deny_modules,
            self.deny_names | other.deny_names,
            self.allow_modules | other.allow_modules,
            self.allow_names | other.allow_names,
        )

    def _denied(self, module: str, name: str) -> Severity | None:
        return self.deny_names.get((module, name)) or self._denied_module(module)

    def _denied_module(self, module: str) -> Severity | None:
        parts = module.split(".")
        for end in range(len(parts), 0, -1):
            severity = self.deny_modules.get(".".join(parts[:end]))
            if severity is not None:
                return severity
        return None


def python3_spellings(module: str, name: str) -> list[tuple[str, str]]:
    """The global as written plus its Python 3 alias, as ``pickle`` maps it.

    ``pickle`` applies ``_compat_pickle`` mappings for protocols below 3 (with the
    default ``fix_imports=True``); both spellings are returned so classification
    holds whichever protocol the stream declares.

    Example:
        >>> python3_spellings("__builtin__", "exec")
        [('__builtin__', 'exec'), ('builtins', 'exec')]
    """
    pairs = [(module, name)]
    if (module, name) in _compat_pickle.NAME_MAPPING:
        pairs.append(_compat_pickle.NAME_MAPPING[(module, name)])
    elif module in _compat_pickle.IMPORT_MAPPING:
        pairs.append((_compat_pickle.IMPORT_MAPPING[module], name))
    return pairs


def _traversals(module: str, name: str) -> list[tuple[str, str]]:
    """Pairs an attribute walk over a dotted name passes through.

    ``posixpath`` + ``os.system`` walks ``posixpath.os`` (module ``os``) and then
    ``os.system``, so both ``(posixpath, os)`` and ``(os, system)`` are returned.
    """
    parts = name.split(".")
    if len(parts) == 1:
        return []
    return [(module, parts[0])] + [(".".join(parts[:k]), parts[k]) for k in range(1, len(parts))]


@cache
def default_policy() -> PicklePolicy:
    """Load the policy shipped with ModelSentry (parsed once, then cached)."""
    text = resources.files("modelsentry.models").joinpath("policies/pickle.yaml").read_text("utf-8")
    source = "built-in pickle policy"
    return pickle_policy(parse_document(text, source), source)


def read_policy(path: Path) -> dict[object, object]:
    """Read a policy file without interpreting its sections.

    Args:
        path: YAML policy file.

    Raises:
        PolicyError: If the file is missing, too large or not a policy.
    """
    try:
        size = path.stat().st_size
        if size > MAX_POLICY_BYTES:
            msg = f"policy {path} is {size} bytes; the limit is {MAX_POLICY_BYTES}"
            raise PolicyError(msg)
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"cannot read policy {path}: {exc}"
        raise PolicyError(msg) from exc
    return parse_document(text, str(path))


def parse_document(text: str, source: str) -> dict[object, object]:
    """Parse policy YAML and check its version.

    Args:
        text: YAML document.
        source: Name used in error messages.

    Raises:
        PolicyError: If the text is not YAML or not a mapping of the known version.
    """
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        msg = f"{source}: invalid YAML: {exc}"
        raise PolicyError(msg) from exc
    if not isinstance(document, dict) or document.get("version") != _POLICY_VERSION:
        msg = f"{source}: expected a mapping with 'version: {_POLICY_VERSION}'"
        raise PolicyError(msg)
    return document


def pickle_policy(document: Mapping[object, object], source: str) -> PicklePolicy:
    """Validate the lists of a policy document.

    Args:
        document: Mapping with ``version`` and optionally ``deny`` and ``allow``.
        source: Name used in error messages.

    Raises:
        PolicyError: If the document does not follow the policy schema.
    """
    unknown_keys = set(document) - {"version", "deny", "allow"}
    if unknown_keys:
        msg = f"{source}: unknown top-level keys {sorted(map(str, unknown_keys))}"
        raise PolicyError(msg)
    deny_modules: dict[str, Severity] = {}
    deny_names: dict[tuple[str, str], Severity] = {}
    for module, names, severity in _entries(document.get("deny", []), source, deny=True):
        if names is None:
            deny_modules[module] = severity
        else:
            deny_names.update(((module, name), severity) for name in names)
    allow_modules: set[str] = set()
    allow_names: set[tuple[str, str]] = set()
    for module, names, _ in _entries(document.get("allow", []), source, deny=False):
        if names is None:
            allow_modules.add(module)
        else:
            allow_names.update((module, name) for name in names)
    return PicklePolicy(deny_modules, deny_names, frozenset(allow_modules), frozenset(allow_names))


def _entries(
    raw: object, source: str, *, deny: bool
) -> list[tuple[str, list[str] | None, Severity]]:
    """Validate a ``deny``/``allow`` list; ``names`` is ``None`` for the wildcard."""
    section = "deny" if deny else "allow"
    if not isinstance(raw, list):
        msg = f"{source}: '{section}' must be a list"
        raise PolicyError(msg)
    return [
        _entry(item, f"{source}: {section}[{index}]", deny=deny) for index, item in enumerate(raw)
    ]


def _entry(item: object, where: str, *, deny: bool) -> tuple[str, list[str] | None, Severity]:
    allowed_keys = {"module", "names", "severity"} if deny else {"module", "names"}
    if not isinstance(item, dict) or set(item) - allowed_keys or "module" not in item:
        msg = f"{where}: expected keys {sorted(allowed_keys)} with at least 'module'"
        raise PolicyError(msg)
    module, names = item["module"], item.get("names")
    if not isinstance(module, str) or not module:
        msg = f"{where}: 'module' must be a non-empty string"
        raise PolicyError(msg)
    if names != _WILDCARD and not (
        isinstance(names, list) and names and all(isinstance(n, str) and n for n in names)
    ):
        msg = f"{where}: 'names' must be \"*\" or a non-empty list of strings"
        raise PolicyError(msg)
    severity = _severity(item.get("severity", Severity.CRITICAL.value), where)
    return module, None if names == _WILDCARD else names, severity


def _severity(raw: object, where: str) -> Severity:
    valid = sorted(s.value for s in _DENY_SEVERITIES)
    if not isinstance(raw, str) or raw not in valid:
        msg = f"{where}: 'severity' must be one of {valid}"
        raise PolicyError(msg)
    return Severity(raw)
