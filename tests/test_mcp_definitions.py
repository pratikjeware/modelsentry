"""Tests for reading captured MCP server definitions."""

import json
from pathlib import Path

import pytest

from modelsentry.mcp import definitions
from modelsentry.mcp.definitions import Item, load_capture, parse_capture
from modelsentry.mcp.errors import CaptureError


def test_capture_with_every_kind_of_item() -> None:
    (server,) = parse_capture(
        {
            "servers": [
                {
                    "name": "s",
                    "instructions": "hello",
                    "tools": [{"name": "t"}],
                    "prompts": [{"name": "p"}],
                    "resources": [{"name": "r", "uri": "file:///x"}],
                    "resourceTemplates": [{"name": "rt"}],
                }
            ]
        },
        "file",
    )
    assert server.name == "s"
    labels = [item.label for item in server.items]
    assert labels == ["instructions", "tool t", "prompt p", "resource r", "resource template rt"]
    assert server.tool_names == {"t"}


def test_texts_cover_keys_nested_values_and_unknown_fields_but_not_icons() -> None:
    schema = {"properties": {"q": {"enum": ["a", 1], "x-custom": "b"}}}
    item = Item("tool", "t", {"name": "t", "icons": [{"src": "data:"}], "inputSchema": schema})
    texts = [(text.where, text.value, text.is_key) for text in item.texts()]
    assert ("inputSchema.properties.q", "q", True) in texts
    assert ("inputSchema.properties.q.enum[0]", "a", False) in texts
    assert ("inputSchema.properties.q.x-custom", "b", False) in texts
    assert not any("icons" in where or "data:" in value for where, value, _ in texts)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be a JSON object"),
        ({"servers": {}}, "'servers' is not a list"),
        ({"servers": ["x"]}, "f#0: no 'tools'"),
        ({"result": {}}, "f: no 'tools'"),
        ({"name": 1, "tools": []}, "'name' is not a string"),
        ({"tools": {}}, "'tools' is not a list"),
        ({"tools": ["x"]}, "a tool is not an object"),
        ({"prompts": [{"name": 1}]}, "a prompt is not an object"),
    ],
)
def test_other_documents_are_rejected(document: object, message: str) -> None:
    with pytest.raises(CaptureError, match=message):
        parse_capture(document, "f")


def test_load_capture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "calc.json"
    with pytest.raises(CaptureError, match="not a regular file"):
        load_capture(path)
    path.write_text(json.dumps({"tools": [], "prompts": None}), encoding="utf-8")
    assert load_capture(path)[0].name == "calc"
    path.write_bytes(b'{"a":' * 200_000)
    with pytest.raises(CaptureError, match="nested too deeply"):
        load_capture(path)
    path.write_bytes(b"\xff")
    with pytest.raises(CaptureError, match="not valid JSON"):
        load_capture(path)
    monkeypatch.setattr(definitions, "MAX_CAPTURE_BYTES", 0)
    with pytest.raises(CaptureError, match="larger than 0 bytes"):
        load_capture(path)


def test_unreadable_capture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "calc.json"
    path.write_bytes(b"{}")

    def denied(*_args: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", denied)
    with pytest.raises(CaptureError, match="Permission denied"):
        load_capture(path)
