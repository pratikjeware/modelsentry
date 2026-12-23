"""Tests for the MCP client configuration parser."""

import json
import os
from pathlib import Path

import pytest

from modelsentry.mcp import config_parse
from modelsentry.mcp.config_parse import McpConfig, McpServer, Transport, load_config, parse_config
from modelsentry.mcp.errors import McpConfigError


def parse(document: object) -> McpConfig:
    return parse_config(json.dumps(document).encode(), "test.json")


def one(entry: object) -> McpServer:
    config = parse({"mcpServers": {"s": entry}})
    assert config.problems == ()
    return config.servers[0]


def test_claude_desktop_and_cursor_stdio_server() -> None:
    server = one(
        {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/me"],
            "env": {"API_KEY": "secret-value"},
        }
    )
    assert server.transport is Transport.STDIO
    assert server.command == "npx"
    assert server.args == ("-y", "@modelcontextprotocol/server-filesystem", "/home/me")
    assert server.env == {"API_KEY": "secret-value"}
    assert "secret-value" not in repr(server)


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        ("http", Transport.HTTP),
        ("streamable-http", Transport.HTTP),
        ("sse", Transport.SSE),
        ("ws", Transport.WEBSOCKET),
        (None, Transport.HTTP),
    ],
)
def test_remote_transports(declared: str | None, expected: Transport) -> None:
    server = one(
        {
            "type": declared,
            "url": "https://example.com/mcp",
            "headers": {"Authorization": "Bearer ${TOKEN}"},
            "headersHelper": "/opt/token.sh",
        }
    )
    assert server.transport is expected
    assert server.url == "https://example.com/mcp"
    assert server.headers == {"Authorization": "Bearer ${TOKEN}"}
    assert server.headers_helper == "/opt/token.sh"


def test_vs_code_servers_with_comments_trailing_commas_and_bom() -> None:
    text = """\ufeff{
      // "hidden": {"command": "no"}
      "inputs": [{"type": "promptString", "id": "k"},],
      "servers": {
        "s": {
          "type": "stdio", /* block
          comment */ "command": "node",
          "args": ["http://x//y", "/* kept */", "a,]", "quote\\" // kept",],
          "env": {"PORT": 8080, "DEBUG": null},
        },
      },
    }"""
    config = parse_config(text.encode(), "mcp.json")
    assert config.problems == ()
    (server,) = config.servers
    assert server.section == "servers"
    assert server.args == ("http://x//y", "/* kept */", "a,]", 'quote" // kept')
    assert server.env == {"PORT": "8080", "DEBUG": None}


def test_every_section_is_searched() -> None:
    entry = {"command": "node"}
    config = parse(
        {
            "mcpServers": {"user": entry},
            "servers": {"vscode": entry},
            "projects": {"/repo": {"mcpServers": {"local": entry}}, "/other": {}, "/bad": 1},
            "unwrapped": entry,
            "theme": {"name": "dark"},
        }
    )
    assert [(s.name, s.section) for s in config.servers] == [
        ("user", "mcpServers"),
        ("vscode", "servers"),
        ("local", "projects./repo.mcpServers"),
        ("unwrapped", "(top level)"),
    ]


def test_empty_section_is_valid() -> None:
    assert parse({"mcpServers": {}}) == McpConfig("test.json", (), ())


@pytest.mark.parametrize(
    ("entry", "problem"),
    [
        ("npx", "is not an object"),
        ({}, "has no 'url'"),
        ({"type": "stdio", "url": "https://x"}, "has no 'command'"),
        ({"type": "http", "command": "x"}, "has no 'url'"),
        ({"type": "carrier\x1bpigeon"}, "has unknown type 'carrier\\x1bpigeon'"),
        ({"type": ["stdio"], "command": "x"}, "has unknown type ['stdio']"),
        ({"command": ["npx"]}, "'command' is not a string"),
        ({"command": "npx", "args": "-y pkg"}, "'args' is not a list of strings"),
        ({"command": "npx", "args": [1]}, "'args' is not a list of strings"),
        ({"command": "npx", "env": ["A=1"]}, "'env' is not an object"),
        ({"command": "npx", "env": {"A": True}}, "'env' has a value that is not"),
    ],
)
def test_malformed_entry_does_not_hide_its_neighbours(entry: object, problem: str) -> None:
    config = parse({"mcpServers": {"bad": entry, "good": {"command": "node"}}})
    assert [s.name for s in config.servers] == ["good"]
    assert len(config.problems) == 1
    assert config.problems[0].startswith(f"server 'bad' in mcpServers: {problem}")


def test_section_of_wrong_type_is_a_problem() -> None:
    assert parse({"mcpServers": []}).problems == ("mcpServers is not an object",)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{", "not valid JSON"),
        (b'{"mcpServers": {} /* open', "not valid JSON"),
        (b'{"mcpServers": "open', "not valid JSON"),
        (b"\xff\xfe", "not valid JSON"),
        (b"[]", "does not contain a JSON object"),
        (b'{"theme": "dark"}', "no MCP servers section"),
        (b'{"a":' * 200_000, "nested too deeply"),
        # Took quadratic time while a lone backslash at the end broke the string pattern.
        (b'"\\' * 100_000, "not valid JSON"),
    ],
)
def test_unusable_documents_fail(data: bytes, message: str) -> None:
    with pytest.raises(McpConfigError, match=message):
        parse_config(data, "x.json")


def test_json_error_position_ignores_stripped_comments() -> None:
    with pytest.raises(McpConfigError, match="line 3 column 1 "):
        parse_config(b'{ /* a\n b */ "servers": {},\n!}', "x.json")


def test_load_config_checks_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "mcp.json"
    with pytest.raises(McpConfigError, match="not a regular file"):
        load_config(path)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(McpConfigError, match="not a regular file"):
        load_config(fifo)
    path.write_bytes(b'{"servers": {}}')
    assert load_config(path) == McpConfig(str(path), (), ())
    monkeypatch.setattr(config_parse, "MAX_CONFIG_BYTES", 4)
    with pytest.raises(McpConfigError, match="larger than 4 bytes"):
        load_config(path)


def test_unreadable_file_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "mcp.json"
    path.write_bytes(b"{}")

    def denied(*_args: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", denied)
    with pytest.raises(McpConfigError, match="Permission denied"):
        load_config(path)
