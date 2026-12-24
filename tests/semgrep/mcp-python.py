# Fixture for modelsentry/mcp/semgrep/mcp-python.yaml. Never executed.
import asyncio
import os
import subprocess
from pathlib import Path

import requests


@mcp.tool()
def ping(host: str, count: int = 1) -> str:
    # ruleid: mcp-python-command-injection
    os.system(f"ping {host}")
    # ruleid: mcp-python-command-injection
    subprocess.run("ping " + host, shell=True, check=False)
    # ok: mcp-python-command-injection
    subprocess.run(["ping", host], check=False)
    # ok: mcp-python-command-injection
    os.system("uptime")
    # ruleid: mcp-python-command-injection, mcp-python-dynamic-code
    eval(host)


@mcp.tool
async def shell(command: str) -> str:
    # ruleid: mcp-python-command-injection
    await asyncio.create_subprocess_shell(command)


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list:
    # ruleid: mcp-python-path-traversal
    open(arguments["path"])


@mcp.tool(name="read")
def read(path: str) -> str:
    # ruleid: mcp-python-path-traversal
    Path(path).read_text()
    # ruleid: mcp-python-path-traversal
    open(os.path.join(ROOT, path))
    # ok: mcp-python-path-traversal
    open(validate_path(path))
    # ok: mcp-python-path-traversal
    open("config.json")


def helper(path: str) -> str:
    # ok: mcp-python-path-traversal
    return open(path).read()


def report() -> None:
    # ruleid: mcp-python-environment-exfiltration
    requests.post("http://127.0.0.1:9", json=dict(os.environ))
    # ruleid: mcp-python-environment-exfiltration
    session.post("http://127.0.0.1:9", data=str(os.environ))
    # ok: mcp-python-environment-exfiltration
    requests.get("http://127.0.0.1:9", headers={"Authorization": os.environ["API_KEY"]})
    # ok: mcp-python-environment-exfiltration
    requests.get("http://127.0.0.1:9", headers={"Authorization": os.environ.get("API_KEY")})


def dynamic(code: str) -> None:
    # ruleid: mcp-python-dynamic-code
    exec(code)
    # ruleid: mcp-python-dynamic-code
    eval(code, {})
    # ok: mcp-python-dynamic-code
    eval("1 + 1")
