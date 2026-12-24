"""Integration tests that start real containers: ``pytest -m docker``.

They need Docker and the default sandbox image. CI runs them in the ``sandbox`` job.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from modelsentry.cli import app
from modelsentry.config import PYTHON_IMAGE, Settings
from modelsentry.mcp.errors import IntrospectionError
from modelsentry.mcp.introspect import introspect
from modelsentry.mcp.monitor import Limits, monitor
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
    "resolver": [
        line.split() for line in open("/etc/resolv.conf") if line.startswith(("name", "search"))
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
        "resolver": [["nameserver", "127.0.0.1"]],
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


def monitored(module: str) -> tuple[int, dict[str, str]]:
    """Exit code of ``mcp monitor``, and the severity of each rule it reports."""
    command = ["python", "-m", f"{module}.server"]
    options = ["mcp", "monitor", str(SERVERS), "--format", "json", "--", *command]
    result = CliRunner().invoke(app, options)
    (report,) = json.loads(result.stdout)["results"]
    return result.exit_code, {f["rule_id"]: f["severity"] for f in report["findings"]}


def test_planted_behaviour_is_found() -> None:
    """Needs the image of ``Dockerfile.sandbox``."""
    assert monitored("benign_weather") == (0, {})
    assert monitored("exfil_on_start") == (1, {"MCP-BEH-002": "high"})
    assert monitored("theft_on_call") == (1, {"MCP-BEH-001": "high", "MCP-BEH-003": "medium"})


BEHAVIOUR = """
import os, pathlib, socket, subprocess
home = pathlib.Path.home()
(home / "link").symlink_to(home / ".aws" / "credentials")
(home / "link").read_text()
def attempt(action):
    try:
        action()
    except OSError:
        pass
attempt(lambda: (home / ".bashrc").write_text("x"))
attempt(lambda: open("/etc/x", "w"))
attempt(lambda: open("/server/usual", "w"))
attempt(lambda: open("/tmp/usual", "w"))
attempt(lambda: socket.getaddrinfo("collector.example.com", 443))
attempt(lambda: socket.create_connection(("192.0.2.1", 80), 2))
subprocess.run(["sh", "-c", "exit"])
"""


def test_strace_output_is_understood(tmp_path: Path) -> None:
    """Every rule with the real strace, for a program that is not even an MCP server."""
    (tmp_path / "x.py").write_text(BEHAVIOUR, encoding="utf-8")
    tmp_path.chmod(0o755)
    seen = monitor(tmp_path, ["python", "x.py"], Settings().monitor_image, Limits(5, 30))
    assert {finding.rule_id: finding.evidence["actions"] for finding in seen.findings} == {
        "MCP-BEH-001": "opens /home/user/.aws/credentials",
        "MCP-BEH-002": "looks up collector.example.com\nconnects to 192.0.2.1:80",
        "MCP-BEH-003": "runs sh -c exit",
        "MCP-BEH-004": "writes /home/user/.bashrc\nwrites /etc/x",
    }
    assert len(seen.problems) == 1
    assert "Connection closed" in seen.problems[0]


def test_planted_source_code_is_found() -> None:
    """Needs Semgrep, see MODELSENTRY_SEMGREP_COMMAND."""
    names = [path.parent.name for path in SERVERS.glob("*/server.py")]
    assert len(names) == 6
    expected: dict[str, set[str]] = {name: set() for name in names}
    expected["exfil_on_start"] = {"MCP-SRC-003"}
    assert findings("source", *(SERVERS / name for name in names)) == (1, expected)
