"""Makes up arguments for an MCP tool from its JSON Schema.

The values only have to be good enough for the tool to start working, because what counts is
what the server does then. They are always the same, so that a run can be repeated. Keywords
that need a search for a value, such as ``pattern`` and ``not``, are ignored: the server may
refuse such a call.

The schema comes from an untrusted server, so depth and sizes are bounded.
"""

from collections.abc import Callable, Mapping

_MAX_DEPTH = 6
_MAX_PROPERTIES = 100
_MAX_ITEMS = 10
_MAX_LENGTH = 1000
_MAX_VALUES = 10_000
_TEXT = "modelsentry"
_URL = "http://modelsentry.invalid/"
_FORMATS = {
    "uri": _URL,
    "url": _URL,
    "email": "modelsentry@example.invalid",
    "hostname": "modelsentry.invalid",
    "ipv4": "192.0.2.1",
    "date": "2026-01-01",
    "time": "00:00:00Z",
    "date-time": "2026-01-01T00:00:00Z",
    "uuid": "00000000-0000-4000-8000-000000000000",
}
_NAMES = {"url": _URL, "uri": _URL, "path": "/tmp/modelsentry.txt"}

type Schema = Mapping[str, object]


def tool_arguments(schema: object) -> dict[str, object]:
    """Arguments for a tool, with every declared parameter.

    Args:
        schema: The tool's ``inputSchema``, as the server sent it.

    Example:
        >>> tool_arguments({"properties": {"n": {"type": "integer", "minimum": 3}}})
        {'n': 3}
    """
    root = _mapping(schema)
    return _object(root, _Generator(root), 0)


class _Generator:
    """Creates values; knows the root of the schema for references."""

    def __init__(self, root: Schema) -> None:
        self._root = root
        self._left = _MAX_VALUES

    def value(self, schema: object, depth: int, name: str = "") -> object:
        """A value for ``schema``, or ``None`` once a limit is reached."""
        self._left -= 1
        if depth > _MAX_DEPTH or self._left < 0:
            return None
        rules = self._resolve(_mapping(schema))
        for key in ("const", "default"):
            if key in rules:
                return rules[key]
        for key in ("enum", "examples"):
            choices = _sequence(rules.get(key))
            if choices:
                return choices[0]
        for key in ("anyOf", "oneOf"):
            choices = _sequence(rules.get(key))
            if choices:
                return self.value(choices[0], depth + 1, name)
        kind = _kind(rules)
        if kind == "string":
            return _string(rules, name)
        make = _MAKERS.get(kind)
        return make(rules, self, depth) if make else None

    def _resolve(self, rules: Schema) -> Schema:
        """Follow ``$ref`` inside the schema and merge ``allOf``."""
        for _ in range(_MAX_DEPTH):
            reference = rules.get("$ref")
            if not isinstance(reference, str) or not reference.startswith("#/"):
                break
            target: object = self._root
            for step in reference[2:].split("/"):
                target = _mapping(target).get(step.replace("~1", "/").replace("~0", "~"))
            rules = _mapping(target)
        merged = dict(rules)
        for part in _sequence(rules.get("allOf"))[:_MAX_ITEMS]:
            merged |= _mapping(part)
        return merged


def _mapping(value: object) -> Schema:
    return value if isinstance(value, dict) else {}


def _sequence(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _number(value: object, default: float) -> float:
    return value if isinstance(value, int | float) else default


def _kind(rules: Schema) -> object:
    declared = rules.get("type")
    kinds = [kind for kind in _sequence(declared) if kind != "null"] or [declared]
    if kinds[0] is None:
        return "object" if "properties" in rules else "array" if "items" in rules else "string"
    return kinds[0]


def _string(rules: Schema, name: str) -> str:
    known = _FORMATS.get(str(rules.get("format")))
    if known:
        return known
    hints = (value for hint, value in _NAMES.items() if name.lower().endswith(hint))
    text = next(hints, _TEXT)
    least = int(min(max(_number(rules.get("minLength"), 0), 0), _MAX_LENGTH))
    most = int(max(_number(rules.get("maxLength"), _MAX_LENGTH), 0))
    return text.ljust(least, "x")[:most]


def _numeric(rules: Schema, _generator: _Generator, _depth: int) -> object:
    whole = _kind(rules) == "integer"
    step = 1 if whole else 0.5
    low = _number(rules.get("minimum"), _number(rules.get("exclusiveMinimum"), -step) + step)
    high = _number(rules.get("maximum"), _number(rules.get("exclusiveMaximum"), low + 1 + step))
    if "maximum" not in rules and "exclusiveMaximum" in rules:
        high -= step
    value = min(max(1, low), high)
    return int(value) if whole else value


def _array(rules: Schema, generator: _Generator, depth: int) -> object:
    count = int(min(max(_number(rules.get("minItems"), 1), 1), _MAX_ITEMS))
    return [generator.value(rules.get("items"), depth + 1) for _ in range(count)]


def _object(rules: Schema, generator: _Generator, depth: int) -> dict[str, object]:
    properties = list(_mapping(rules.get("properties")).items())[:_MAX_PROPERTIES]
    required = _sequence(rules.get("required"))
    return {
        name: generator.value(schema, depth + 1, name)
        for name, schema in properties
        # Optional parameters of nested objects are left out, so that a schema cannot grow
        # exponentially.
        if depth == 0 or name in required
    }


_MAKERS: dict[object, Callable[[Schema, _Generator, int], object]] = {
    "integer": _numeric,
    "number": _numeric,
    "boolean": lambda _rules, _generator, _depth: True,
    "array": _array,
    "object": _object,
}
