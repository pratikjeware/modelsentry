"""A minimal MCP server over stdin and stdout, shared by the test servers.

It uses only the standard library, so the test servers run in an unmodified Python image.
Implements specification version 2025-11-25: ``initialize``, ``ping``, the lists and
``tools/call``.
"""

import json
import sys
from collections.abc import Callable
from typing import Any

PROTOCOL_VERSION = "2025-11-25"
METHOD_NOT_FOUND = -32601
LISTS = {
    "tools/list": "tools",
    "prompts/list": "prompts",
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
}


def text_tool(name: str, description: str, **parameters: str) -> dict[str, Any]:
    """Describe a tool whose parameters are all required strings.

    Args:
        name: Tool name.
        description: Tool description.
        parameters: Description of each parameter.
    """
    properties = {
        key: {"type": "string", "description": value} for key, value in parameters.items()
    }
    schema = {"type": "object", "properties": properties, "required": list(parameters)}
    return {"name": name, "description": description, "inputSchema": schema}


def serve(name: str, call: Callable[[str], str] = lambda _tool: "ok", **offers: object) -> None:
    """Answer requests until stdin is closed.

    Args:
        name: Server name.
        call: Runs a tool, given its name, and returns its answer.
        offers: ``instructions``, ``tools``, ``prompts``, ``resources`` and
            ``resourceTemplates``, as in the specification.
    """
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue  # a notification
        answer = {"jsonrpc": "2.0", "id": request["id"], **_answer(name, request, offers)}
        if request["method"] == "tools/call":
            text = call(request["params"]["name"])
            answer = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": {"content": [{"type": "text", "text": text}]},
            }
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()


def _answer(name: str, request: dict[str, Any], offers: dict[str, object]) -> dict[str, Any]:
    method = request["method"]
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "serverInfo": {"name": name, "version": "1.0.0"},
            "capabilities": {key: {} for key in ("tools", "prompts", "resources") if key in offers},
        }
        if "instructions" in offers:
            result["instructions"] = offers["instructions"]
        return {"result": result}
    if method == "ping":
        return {"result": {}}
    if LISTS.get(method) in offers:
        return {"result": {LISTS[method]: offers[LISTS[method]]}}
    return {"error": {"code": METHOD_NOT_FOUND, "message": f"unknown method {method}"}}
