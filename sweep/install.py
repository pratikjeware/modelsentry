"""Installs published MCP servers without running any of their code (ADR 0018).

npm and pip run in a container that has network access but sees nothing of this machine except
one empty directory. Both are told not to run code of the packages: npm ignores install
scripts, and pip accepts wheels only. The server itself starts later, in the sandbox without
network of :mod:`modelsentry.mcp.sandbox`. Options checked with npm 11.21.3 and pip 25.0.1.
"""

import json
import os
import subprocess
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from modelsentry.config import PYTHON_IMAGE
from modelsentry.errors import ModelSentryError
from modelsentry.mcp.package_refs import Ecosystem, PackageRef
from modelsentry.mcp.sandbox import SANDBOX_USER, bind_mount, container
from modelsentry.models.external import Runner, run_process
from modelsentry.models.limits import MIB
from modelsentry.models.text import shorten

NODE_IMAGE = (  # node:24-trixie-slim, as in Dockerfile.sandbox
    "node@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6"
)
_IMAGES = {Ecosystem.NPM: NODE_IMAGE, Ecosystem.PYPI: PYTHON_IMAGE}
_HARDENING = (
    "--read-only",
    "--tmpfs=/tmp:rw,nosuid,nodev,size=1g",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=256",
    "--memory=2g",
    "--memory-swap=2g",
    "--cpus=2",
    "--log-driver=none",
    "--env=HOME=/tmp",
)
_NPM = (
    *("npm", "install", "--prefix=/server", "--ignore-scripts", "--omit=dev"),
    *("--no-audit", "--no-fund", "--no-update-notifier", "--no-package-lock"),
)
_PIP = ("pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--only-binary=:all:")
_MAX_TEXT_BYTES = MIB
_MAX_READMES = 5


class InstallError(ModelSentryError):
    """The package cannot be installed this way, or has no server to start."""


@dataclass(frozen=True, slots=True)
class Installed:
    """An installed server.

    Attributes:
        root: Directory with the server and its dependencies, shown to the sandbox.
        code: Directory with only the package's own files.
        image: Docker image with the runtime.
        command: Command that starts the server; ``None`` if the package has no program.
        options: Options of ``docker run`` that the server needs.
        readme: The package's description.
    """

    root: Path
    code: Path
    image: str
    command: tuple[str, ...] | None
    options: tuple[str, ...]
    readme: str


@dataclass(frozen=True, slots=True)
class Installer:
    """Runs npm and pip in containers.

    Attributes:
        docker_options: Further options of ``docker run``, for example for a proxy.
        timeout: Seconds for one run of npm or pip.
        runner: Process runner (injected for tests).
    """

    docker_options: tuple[str, ...] = ()
    timeout: float = 300.0
    runner: Runner = run_process

    @contextmanager
    def installed(self, ref: PackageRef) -> Iterator[Installed]:
        """Install one package into a temporary directory.

        Args:
            ref: A package with name and exact version.

        Raises:
            InstallError: npm or pip could not install it, or did not finish in time.
            SandboxError: Docker does not answer, or an image is missing.
        """
        with tempfile.TemporaryDirectory(prefix="modelsentry-sweep-") as directory:
            root = Path(directory, "server")
            root.mkdir()
            root.chmod(0o755)  # the server runs as another user
            if ref.ecosystem is Ecosystem.NPM:
                self._run(ref, root, (*_NPM, "--", f"{ref.name}@{ref.version}"))
                yield _npm_server(root, str(ref.name))
            else:
                spec = f"{ref.name}=={ref.version}"
                # Once alone, to tell its files from those of its dependencies.
                self._run(ref, root, (*_PIP, "--no-deps", "--target=/server/package", "--", spec))
                self._run(ref, root, (*_PIP, "--target=/server/all", "--", spec))
                yield _python_server(root, str(ref.name))

    def _run(self, ref: PackageRef, root: Path, command: Sequence[str]) -> None:
        image = _IMAGES[ref.ecosystem]
        with container(image, self.runner) as name:
            argv = [
                *("docker", "run", "--rm", "--pull=never", f"--name={name}"),
                *_HARDENING,
                f"--user={_owner(root)}",
                *self.docker_options,
                bind_mount(root, "/server"),
                f"--entrypoint={command[0]}",
                image,
                *command[1:],
            ]
            try:
                output = self.runner(argv, self.timeout)
            except subprocess.TimeoutExpired as exc:
                msg = f"{command[0]} did not finish within {self.timeout:g} seconds"
                raise InstallError(msg) from exc
        if output.returncode != 0:
            lines = [line for line in output.stderr.splitlines() if "rror" in line]
            msg = f"{command[0]} failed: {shorten(lines[0] if lines else output.stderr.strip())}"
            raise InstallError(msg)


def _owner(root: Path) -> str:
    """User inside the container: the one who has to delete the files, but never root."""
    if os.getuid() != 0:
        return f"{os.getuid()}:{os.getgid()}"
    os.chown(root, *map(int, SANDBOX_USER.split(":")))
    return SANDBOX_USER


def _npm_server(root: Path, name: str) -> Installed:
    code = root / "node_modules" / name
    manifest = _manifest(_read(code / "package.json", root))
    programs = manifest.get("bin")
    if isinstance(programs, str):
        programs = {"": programs}
    program = _choose(programs if isinstance(programs, dict) else {}, name.rpartition("/")[2])
    command = ("node", f"/server/node_modules/{name}/{program}") if program else None
    return Installed(root, code, NODE_IMAGE, command, ("--env=HOME=/tmp",), _readme(code, root))


def _manifest(text: str) -> dict[str, object]:
    try:
        manifest = json.loads(text)
    except (ValueError, RecursionError) as exc:
        msg = "package.json is not readable"
        raise InstallError(msg) from exc
    return manifest if isinstance(manifest, dict) else {}


def _python_server(root: Path, name: str) -> Installed:
    code = root / "package"
    scripts = {path.name: path.name for path in sorted(code.glob("bin/*"))}
    script = _choose(scripts, name)
    command = ("python", f"/server/package/bin/{script}") if script else None
    options = ("--env=HOME=/tmp", "--env=PYTHONPATH=/server/all")
    metadata = "\n".join(_read(path, root) for path in sorted(code.glob("*.dist-info/METADATA")))
    return Installed(root, code, PYTHON_IMAGE, command, options, metadata)


def _choose(programs: Mapping[str, object], name: str) -> str | None:
    """The program that ``npx`` or ``uvx`` starts: the only one, or the one named alike."""
    chosen = next(iter(programs.values())) if len(programs) == 1 else programs.get(name)
    return chosen if isinstance(chosen, str) else None


def _readme(code: Path, root: Path) -> str:
    paths = [path for path in sorted(code.iterdir()) if path.name.lower().startswith("readme")]
    return "\n".join(_read(path, root) for path in paths[:_MAX_READMES])


def _read(path: Path, root: Path) -> str:
    """Start of an untrusted text file; empty if it is missing or a link that leads outside."""
    if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        return ""
    with path.open("rb") as handle:
        return handle.read(_MAX_TEXT_BYTES).decode(errors="replace")
