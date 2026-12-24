"""Tests for made-up tool arguments."""

import json

import pytest

from modelsentry.mcp.tool_arguments import tool_arguments


@pytest.mark.parametrize(
    ("schema", "value"),
    [
        ({"type": "string"}, "modelsentry"),
        ({}, "modelsentry"),
        ({"type": "string", "minLength": 13}, "modelsentryxx"),
        ({"type": "string", "minLength": 10**9}, "modelsentry".ljust(1000, "x")),
        ({"type": "string", "maxLength": 3}, "mod"),
        ({"type": "string", "format": "date"}, "2026-01-01"),
        ({"type": "string", "enum": ["b", "a"]}, "b"),
        ({"enum": []}, "modelsentry"),
        ({"const": None}, None),
        ({"type": "integer", "default": 7}, 7),
        ({"type": "integer"}, 1),
        ({"type": "integer", "minimum": 5}, 5),
        ({"type": "integer", "exclusiveMinimum": 5}, 6),
        ({"type": "integer", "maximum": -3}, -3),
        ({"type": "integer", "exclusiveMaximum": 0}, -1),
        ({"type": "number", "minimum": 0, "maximum": 0.5}, 0.5),
        ({"type": "integer", "minimum": "x"}, 1),
        ({"type": ["null", "boolean"]}, True),
        ({"type": "null"}, None),
        ({"type": "array", "items": {"type": "integer"}, "minItems": 2}, [1, 1]),
        ({"items": {"type": "boolean"}}, [True]),
        ({"anyOf": [{"type": "boolean"}, {"type": "null"}]}, True),
        ({"$ref": "#/$defs/a~1b"}, 4),
        ({"$ref": "#/$defs/loop"}, "modelsentry"),
        ({"$ref": "https://example.com/schema"}, "modelsentry"),
        ({"allOf": [{"type": "integer"}, {"minimum": 9}]}, 9),
        (
            {"properties": {"a": {"type": "integer"}, "b": {}}, "required": ["a"]},
            {"a": 1},
        ),
        ("no schema", "modelsentry"),
    ],
)
def test_values(schema: object, value: object) -> None:
    definitions = {"a/b": {"const": 4}, "loop": {"$ref": "#/$defs/loop"}}
    root = {"properties": {"x": schema}, "$defs": definitions}
    assert tool_arguments(root) == {"x": value}


def test_names_give_hints() -> None:
    names = ("url", "imageUrl", "file_path")
    values = tool_arguments({"properties": {name: {"type": "string"} for name in names}})
    url = "http://modelsentry.invalid/"
    assert values == {"url": url, "imageUrl": url, "file_path": "/tmp/modelsentry.txt"}


@pytest.mark.parametrize("schema", [None, [], {}, {"properties": 3}, {"required": ["x"]}])
def test_no_parameters(schema: object) -> None:
    assert tool_arguments(schema) == {}


def test_hostile_schema_stays_small() -> None:
    node = {
        "type": "object",
        "properties": {str(i): {"$ref": "#/$defs/node"} for i in range(1000)},
        "required": ["0", "1"],
    }
    root = {**node, "$defs": {"node": node}}
    assert len(json.dumps(tool_arguments(root))) < 100_000
    lists = {"type": "array", "minItems": 10**9, "items": {"$ref": "#/$defs/lists"}}
    values = tool_arguments({"properties": {"x": lists}, "$defs": {"lists": lists}})
    assert len(json.dumps(values)) < 10_000_000
