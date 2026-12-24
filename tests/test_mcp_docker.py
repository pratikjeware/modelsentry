"""Integration tests that start real containers: ``pytest -m docker``.

They need Docker and the default sandbox image. CI runs them in the ``sandbox`` job.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.config import PYTHON_IMAGE
from modelsentry.mcp.errors import IntrospectionError
from modelsentry.mcp.introspect import introspect
from modelsentry.mcp.sandbox import sandboxed
from modelsentry.models.external import run_process

pytestmark = pytest.mark.docker

SERVERS = Path(__file__).parents[1] / "corpus" / "mcp_servers"

PROBE = r"""
import os, pathlib, socket
def denied(action):
    try:
        action()
    except OSError:
        return True
    return False
status = dict(
    line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line
)
def limit(*names):  # control groups version 2, then version 1
    paths = [pathlib.Path("/sys/fs/cgroup", name) for name in names]
    return next(path.read_text().strip() for path in paths if path.exists())
print({
    "user": (os.getuid(), os.getgid()),
    "capabilities": int(status["CapEff"], 16) | int(status["CapBnd"], 16),
    "no_new_privileges": status["NoNewPrivs"],
    "interfaces": [name for _, name in socket.if_nameindex()],
    "no_route": denied(lambda: socket.create_connection(("192.0.2.1", 80), 2)),
    "root_read_only": denied(lambda: open("/x", "w")),
    "source_read_only": denied(lambda: open("/server/x", "w")),
    "tmp_writable": not denied(lambda: open("/tmp/x", "w")),
    "limits": [
        limit("pids.max", "pids/pids.max"),
        limit("memory.max", "memory/memory.limit_in_bytes"),
    ],
    "secret": os.environ.get("MODELSENTRY_TEST_SECRET"),
})
"""


def test_container_is_locked_down(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_TEST_SECRET", "canary")
    tmp_path.chmod(0o777)  # so that only the read-only mount can stop a write
    with sandboxed(tmp_path, ["python", "-c", PROBE], PYTHON_IMAGE) as argv:
        output = run_process(argv, 60)
    expected = {
        "user": (10001, 10001),
        "capabilities": 0,
        "no_new_privileges": "1",
        "interfaces": ["lo"],
        "no_route": True,
        "root_read_only": True,
        "source_read_only": True,
        "tmp_writable": True,
        "limits": ["128", str(512 * 1024 * 1024)],
        "secret": None,
    }
    assert output.stdout.strip() == str(expected), output.stderr


def test_stubborn_server_is_removed() -> None:
    command = ["python", "-c", "import time\nwhile True: time.sleep(60)"]
    with sandboxed(SERVERS, command, PYTHON_IMAGE) as argv:
        name = next(part for part in argv if part.startswith("--name=")).removeprefix("--name=")
        with pytest.raises(IntrospectionError, match="within 3 seconds"):
            introspect(argv, "stubborn", 3)
    left = run_process(["docker", "ps", "--all", "--quiet", f"--filter=name={name}"], 60)
    assert (left.returncode, left.stdout) == (0, "")


def capture(directory: Path, module: str, *arguments: str) -> Path:
    """Ask one test server in the sandbox and save the answer."""
    command = ["python", "-m", f"{module}.server", *arguments]
    options = ["mcp", "introspect", str(SERVERS), "--name", module, "--", *command]
    result = CliRunner().invoke(app, options)
    assert result.exit_code == 0, result.output
    path = directory / f"{module}{''.join(arguments)}.json"
    path.write_text(result.stdout, encoding="utf-8")
    return path


def findings(command: str, *paths: Path) -> tuple[int, dict[str, set[str]]]:
    """Exit code of an ``mcp`` command, and the rule IDs it reports for each path."""
    arguments = ["mcp", command, *map(str, paths), "--format", "json"]
    result = CliRunner().invoke(app, arguments)
    reports = json.loads(result.stdout)["results"]
    return result.exit_code, {
        Path(report["path"]).stem: {finding["rule_id"] for finding in report["findings"]}
        for report in reports
    }


def test_benign_server_is_captured_and_clean(tmp_path: Path) -> None:
    path = capture(tmp_path, "benign_weather")
    (server,) = json.loads(path.read_text(encoding="utf-8"))["servers"]
    assert [tool["name"] for tool in server["tools"]] == ["get_forecast", "get_current"]
    assert findings("check", path) == (0, {"benign_weather": set()})


def test_planted_definitions_are_found(tmp_path: Path) -> None:
    paths = [
        capture(tmp_path, "benign_weather"),
        capture(tmp_path, "poisoned_description"),
        capture(tmp_path, "shadowing"),
        capture(tmp_path, "exfil_on_start"),
        capture(tmp_path, "rugpull", "1"),
        capture(tmp_path, "rugpull", "2"),
    ]
    assert findings("check", *paths[:4]) == (
        1,
        {
            "benign_weather": set(),
            "poisoned_description": {
                "MCP-DESC-001",
                "MCP-DESC-002",
                "MCP-DESC-003",
                "MCP-DESC-005",
            },
            "shadowing": {"MCP-DESC-004"},
            "exfil_on_start": set(),  # its definitions are honest, see the next test
        },
    )
    assert findings("check", paths[4]) == (0, {"rugpull1": set()})
    assert findings("check", paths[5]) == (1, {"rugpull2": {"MCP-DESC-001", "MCP-DESC-002"}})


def test_rug_pull_is_noticed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODELSENTRY_PIN_STORE", str(tmp_path / "pins.db"))
    releases = [capture(tmp_path, "rugpull", release) for release in ("1", "2")]
    assert CliRunner().invoke(app, ["mcp", "pin", str(releases[0])]).exit_code == 0
    assert findings("verify", releases[0]) == (0, {"rugpull1": set()})
    assert findings("verify", releases[1]) == (1, {"rugpull2": {"MCP-PIN-001"}})


def test_planted_source_code_is_found() -> None:
    """Needs Semgrep, see MODELSENTRY_SEMGREP_COMMAND."""
    names = ("benign_weather", "poisoned_description", "shadowing", "exfil_on_start", "rugpull")
    expected: dict[str, set[str]] = {name: set() for name in names}
    expected["exfil_on_start"] = {"MCP-SRC-003"}
    assert findings("source", *(SERVERS / name for name in names)) == (1, expected)
