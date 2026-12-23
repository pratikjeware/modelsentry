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


def test_benign_server_is_captured_and_clean(tmp_path: Path) -> None:
    command = ["python", "-m", "benign_weather.server"]
    result = CliRunner().invoke(app, ["mcp", "introspect", str(SERVERS), "--", *command])
    assert result.exit_code == 0, result.output
    (server,) = json.loads(result.stdout)["servers"]
    assert [tool["name"] for tool in server["tools"]] == ["get_forecast", "get_current"]
    capture = tmp_path / "weather.json"
    capture.write_text(result.stdout, encoding="utf-8")
    checked = CliRunner().invoke(app, ["mcp", "check", str(capture), "--format", "json"])
    assert checked.exit_code == 0
    assert '"rule_id"' not in checked.stdout
