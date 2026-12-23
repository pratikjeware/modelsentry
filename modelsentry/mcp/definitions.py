"""What an MCP server tells the model: tools, prompts, resources and instructions.

A *capture* is a JSON file holding the answers of one or more servers. Two shapes are read:

* ``{"servers": [{"name": ..., "instructions": ..., "tools": [...], ...}]}``;
* one server's object without the wrapper, so a saved ``tools/list`` result works as is.

Definitions are kept as raw JSON, because an attack can sit in any field, including ones
the specification does not define: the model may be shown the whole schema. Field names
were checked against ``mcp-types`` 2.4.1 (specification versions 2025-11-25 and 2026-07-28).
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from modelsentry.mcp.errors import CaptureError
from modelsentry.models.limits import MIB

MAX_CAPTURE_BYTES = 16 * MIB
_LISTS = {
    "tools": "tool",
    "prompts": "prompt",
    "resources": "resource",
    "resourceTemplates": "resource template",
}


@dataclass(frozen=True, slots=True)
class Text:
    """One string of a definition.

    Attributes:
        where: Path of the string inside its item, e.g. ``"inputSchema.properties.a"``.
        value: The string.
        is_key: Whether it is an object key (such as a parameter name).
    """

    where: str
    value: str
    is_key: bool = False


@dataclass(frozen=True, slots=True)
class Item:
    """One tool, prompt, resource or resource template, or a server's instructions.

    Attributes:
        kind: ``"tool"``, ``"prompt"``, ``"resource"``, ``"resource template"`` or
            ``"instructions"``.
        name: Declared name; empty for instructions.
        definition: The raw JSON object.
    """

    kind: str
    name: str
    definition: dict[str, object]

    @property
    def label(self) -> str:
        """Short description for locations, e.g. ``"tool add"``."""
        return f"{self.kind} {self.name}".rstrip()

    def texts(self) -> Iterator[Text]:
        """Every string and object key, except icons (image data)."""
        pending: list[tuple[str, object]] = [("", self.definition)]
        while pending:
            where, value = pending.pop()
            if isinstance(value, str):
                yield Text(where, value)
            elif isinstance(value, list):
                pending.extend((f"{where}[{i}]", v) for i, v in reversed([*enumerate(value)]))
            elif isinstance(value, dict):
                children = [
                    (f"{where}.{key}".lstrip("."), key, child)
                    for key, child in value.items()
                    if where or key != "icons"
                ]
                yield from (Text(path, key, is_key=True) for path, key, _ in children)
                pending.extend((path, child) for path, _, child in reversed(children))


@dataclass(frozen=True, slots=True)
class ServerDefinitions:
    """Everything one server advertises.

    Attributes:
        name: Name of the server in the client configuration.
        items: Its instructions, tools, prompts, resources and resource templates.
    """

    name: str
    items: tuple[Item, ...]

    @property
    def tool_names(self) -> frozenset[str]:
        """Names of the server's tools."""
        return frozenset(item.name for item in self.items if item.kind == "tool")


def load_capture(path: Path) -> tuple[ServerDefinitions, ...]:
    """Read a capture file.

    Args:
        path: The JSON file. Its stem names a server that has no ``name``.

    Raises:
        CaptureError: The file is unreadable, too large or not a capture. A capture that
            is only partly understood is an error, so that nothing is skipped silently.
    """
    try:
        if not path.is_file():
            msg = f"{path} is not a regular file"
            raise CaptureError(msg)
        with path.open("rb") as handle:
            data = handle.read(MAX_CAPTURE_BYTES + 1)
    except OSError as exc:
        msg = f"cannot read {path}: {exc.strerror}"
        raise CaptureError(msg) from exc
    if len(data) > MAX_CAPTURE_BYTES:
        msg = f"{path} is larger than {MAX_CAPTURE_BYTES} bytes"
        raise CaptureError(msg)
    try:
        document = json.loads(data)
    except RecursionError as exc:
        msg = f"{path} is nested too deeply"
        raise CaptureError(msg) from exc
    except ValueError as exc:  # JSONDecodeError, UnicodeDecodeError, over-long integers
        msg = f"{path} is not valid JSON: {exc}"
        raise CaptureError(msg) from exc
    return parse_capture(document, path.stem)


def parse_capture(document: object, default_name: str) -> tuple[ServerDefinitions, ...]:
    """Turn a decoded capture into definitions.

    Args:
        document: The decoded JSON.
        default_name: Name for a server that does not state one.

    Raises:
        CaptureError: The document is not a capture.

    Example:
        >>> parse_capture({"tools": [{"name": "add"}]}, "calc")[0].tool_names
        frozenset({'add'})
    """
    if not isinstance(document, dict):
        msg = f"{default_name}: a capture must be a JSON object"
        raise CaptureError(msg)
    if "servers" not in document:
        return (_server(document, default_name),)
    servers = document["servers"]
    if not isinstance(servers, list):
        msg = f"{default_name}: 'servers' is not a list"
        raise CaptureError(msg)
    return tuple(_server(server, f"{default_name}#{i}") for i, server in enumerate(servers))


def _server(entry: object, default_name: str) -> ServerDefinitions:
    if not isinstance(entry, dict) or not (entry.keys() & {"instructions", *_LISTS}):
        msg = f"{default_name}: no 'tools', 'prompts', 'resources' or 'instructions'"
        raise CaptureError(msg)
    name = entry.get("name", default_name)
    if not isinstance(name, str):
        msg = f"{default_name}: 'name' is not a string"
        raise CaptureError(msg)
    items: list[Item] = []
    if entry.get("instructions") is not None:
        items.append(Item("instructions", "", {"instructions": entry["instructions"]}))
    for key, kind in _LISTS.items():
        definitions = entry.get(key)
        if definitions is None:
            continue
        if not isinstance(definitions, list):
            msg = f"{default_name}: '{key}' is not a list"
            raise CaptureError(msg)
        items.extend(_item(kind, definition, default_name) for definition in definitions)
    return ServerDefinitions(name, tuple(items))


def _item(kind: str, definition: object, server: str) -> Item:
    name = definition.get("name") if isinstance(definition, dict) else None
    if not isinstance(definition, dict) or not isinstance(name, str):
        msg = f"{server}: a {kind} is not an object with a 'name'"
        raise CaptureError(msg)
    return Item(kind, name, definition)
