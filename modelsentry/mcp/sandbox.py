"""Starts untrusted MCP servers in a locked-down Docker container.

The server sees no network, no file of this machine except its own source code (read-only)
and no environment variable of this process. It runs as an unprivileged user that cannot
gain rights, with limits on memory, CPU time and processes. Options checked against the
``docker run`` reference of Docker 29 (ADR 0013).
"""

import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from modelsentry.mcp.errors import SandboxError
from modelsentry.models.external import Runner, run_process
from modelsentry.models.text import shorten

_DOCKER_TIMEOUT_SECONDS = 60.0
SANDBOX_USER = "10001:10001"
RESOLVER = "127.0.0.1"
"""DNS server of the container: itself. Nothing answers, but programs send their question."""
HARDENING = (
    "--network=none",
    # Without these two, Docker copies the DNS servers and domains of this machine.
    f"--dns={RESOLVER}",
    "--dns-search=.",
    "--read-only",
    "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=128",
    "--memory=512m",
    "--memory-swap=512m",  # equal to --memory: no swap
    "--cpus=1",
    f"--user={SANDBOX_USER}",
    "--log-driver=none",  # otherwise Docker stores all output on the host's disk
)


@contextmanager
def sandboxed(
    source: Path,
    command: Sequence[str],
    image: str,
    runner: Runner = run_process,
    options: Sequence[str] = ("--env=HOME=/tmp",),
) -> Iterator[list[str]]:
    """Prepare a container for one server and remove it afterwards.

    Args:
        source: Directory with the server's code, mounted read-only at ``/server``.
        command: Command that starts the server, run in ``/server``.
        image: Docker image with the runtime. It must be present: it is never pulled here.
        runner: Process runner (injected for tests).
        options: Further options of ``docker run``, at least the home directory.

    Yields:
        The command line that runs the server and connects its stdin and stdout.

    Raises:
        SandboxError: Docker does not answer, or the image is missing.
    """
    with container(image, runner) as name:
        yield _run_command(source, command, image, [f"--name={name}", *options])


@contextmanager
def container(image: str, runner: Runner = run_process) -> Iterator[str]:
    """Reserve a container name, and remove the container of that name afterwards.

    Args:
        image: Image the container will use.
        runner: Process runner (injected for tests).

    Yields:
        The name for ``docker run --name``.

    Raises:
        SandboxError: Docker does not answer, or the image is missing.
    """
    _docker(runner, "image", "inspect", "--format={{.Id}}", "--", image)
    name = f"modelsentry-{uuid.uuid4().hex}"
    try:
        yield name
    finally:
        # Ending the docker client does not end a container that ignores its closed stdin.
        _docker(runner, "rm", "--force", name)


def bind_mount(source: Path, target: str) -> str:
    """The ``docker run`` option that shows a directory of this machine, writable."""
    # The value of --mount is CSV, so the path is quoted.
    path = str(source.resolve()).replace('"', '""')
    return f'--mount=type=bind,"source={path}",target={target}'


def _run_command(
    source: Path, command: Sequence[str], image: str, options: Sequence[str]
) -> list[str]:
    return [
        *("docker", "run", "--rm", "--interactive", "--pull=never"),
        *HARDENING,
        *options,
        f"{bind_mount(source, '/server')},readonly",
        "--workdir=/server",
        f"--entrypoint={command[0]}",
        "--",
        image,
        *command[1:],
    ]


def _docker(runner: Runner, *arguments: str) -> None:
    try:
        output = runner(["docker", *arguments], _DOCKER_TIMEOUT_SECONDS)
    except FileNotFoundError as exc:
        msg = "docker not found: MCP servers are only started inside Docker"
        raise SandboxError(msg) from exc
    # Docker may already be removing a container that has just ended, because of --rm.
    if output.returncode != 0 and "is already in progress" not in output.stderr:
        msg = f"docker {arguments[0]} failed: {shorten(output.stderr.strip())}"
        raise SandboxError(msg)
