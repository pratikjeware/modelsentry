"""Scans public MCP servers.

Two steps, as in :mod:`sweep.hf_sweep`:

* ``list`` reads the official MCP registry (API version 0.1) and npm's search. Servers that
  are not npm or PyPI packages are counted, but cannot be scanned here;
* ``scan`` looks each package up, installs it without running its code, searches the source
  with Semgrep, and starts it in the sandbox to read its tool definitions.

No tool is called, and servers that only run remotely are never contacted.
"""

import logging
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode

import httpx2
import typer

from modelsentry.config import LogLevel, Settings
from modelsentry.findings import Finding, Location, ScanResult
from modelsentry.log import configure_logging
from modelsentry.mcp.definitions import parse_capture
from modelsentry.mcp.errors import (
    CaptureError,
    IntrospectionError,
    RegistryError,
    SourceScanError,
)
from modelsentry.mcp.introspect import introspect
from modelsentry.mcp.package_meta import Observation, check_package
from modelsentry.mcp.package_refs import Ecosystem, PackageRef, parse_spec
from modelsentry.mcp.package_rules import lookalike_of
from modelsentry.mcp.registry import NPM_URL, TIMEOUT_SECONDS, HttpRegistry, Registry, request_json
from modelsentry.mcp.sandbox import sandboxed
from modelsentry.mcp.shadowing import analyse_servers
from modelsentry.mcp.static_source import scan_source
from modelsentry.rules import MCP_LOOKALIKE, MCP_MISSING
from sweep.install import Installed, Installer, InstallError
from sweep.readme import install_pins
from sweep.store import (
    DEFAULT_DATABASE,
    Outcome,
    Source,
    SweepError,
    Target,
    TargetError,
    exit_on_error,
    open_store,
    sample,
    work_through,
)

logger = logging.getLogger("modelsentry.sweep.mcp")

REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0.1/servers"
_PAGE = 100
_NPM_PAGE = 250
_MAX_PAGES = 10_000
"""The registry had 1,043 pages on 2026-12-24."""
_ECOSYSTEMS = {"npm": Ecosystem.NPM, "pypi": Ecosystem.PYPI}


def registry_targets(client: httpx2.Client) -> Iterator[Target]:
    """Every server of the official registry in its latest version.

    Raises:
        SweepError: The registry gave no complete answer.
    """
    query = {"version": "latest", "limit": str(_PAGE)}
    for _ in range(_MAX_PAGES):
        answer = _ask(client, f"{REGISTRY_URL}?{urlencode(query)}")
        for entry in _objects(answer.get("servers")):
            yield _registry_target(_object(entry.get("server")))
        cursor = _object(answer.get("metadata")).get("nextCursor")
        if not cursor:
            return
        query["cursor"] = str(cursor)
    msg = f"the MCP registry has more than {_MAX_PAGES} pages"
    raise SweepError(msg)


def _registry_target(server: dict[str, object]) -> Target:
    packages = _objects(server.get("packages"))
    kinds = sorted({str(package.get("registryType")) for package in packages})
    if server.get("remotes"):
        kinds.append("remote")
    listing: dict[str, object] = {"listed_by": "registry", "kinds": kinds}
    for package in packages:
        kind, name = str(package.get("registryType")), str(package.get("identifier"))
        if kind in _ECOSYSTEMS:
            listing["arguments"] = _arguments(package.get("packageArguments"))
            return Target(f"{kind}:{name}", str(package.get("version") or ""), listing)
    return Target(f"registry:{server.get('name')}", str(server.get("version") or ""), listing)


def _arguments(value: object) -> list[str]:
    """The fixed arguments a server needs, such as a subcommand; others are left to the user."""
    arguments: list[str] = []
    for entry in _objects(value):
        name, text = entry.get("name"), entry.get("value")
        if isinstance(text, str) and "{" not in text:
            arguments.append(f"{name}={text}" if entry.get("type") == "named" else text)
    return arguments


def npm_targets(client: httpx2.Client, pool: int) -> Iterator[Target]:
    """The first ``pool`` packages npm finds for "mcp-server" that have "mcp" in their name.

    Raises:
        SweepError: npm gave no usable answer.
    """
    for start in range(0, pool, _NPM_PAGE):
        query = {"text": "mcp-server", "size": min(_NPM_PAGE, pool - start), "from": start}
        found = _objects(_ask(client, f"{NPM_URL}/-/v1/search?{urlencode(query)}").get("objects"))
        for entry in found:
            package = _object(entry.get("package"))
            name = str(package.get("name"))
            if "mcp" in name.casefold():
                listing: dict[str, object] = {"listed_by": "npm", "kinds": ["npm"]}
                yield Target(f"npm:{name}", str(package.get("version") or ""), listing)
        if not found:
            return


def _ask(client: httpx2.Client, url: str) -> dict[str, object]:
    try:
        return request_json(client, "GET", url) or {}
    except RegistryError as exc:
        msg = f"cannot list servers: {exc}"
        raise SweepError(msg) from exc


def _object(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _objects(value: object) -> list[dict[str, object]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


type SourceScan = Callable[[Path], ScanResult]
type Introspection = Callable[[Installed, str], dict[str, object]]


@dataclass(frozen=True, slots=True)
class Tools:
    """What a scan uses; tests replace the parts that need a network or Docker.

    Attributes:
        registry: Package registries and OSV.
        installer: Installs packages.
        search_source: Searches a directory with Semgrep.
        ask_server: Starts a server in the sandbox and returns its capture.
    """

    registry: Registry
    installer: Installer
    search_source: SourceScan
    ask_server: Introspection


def scan_server(target: Target, tools: Tools, now: datetime) -> Outcome:
    """Examine one server as far as possible.

    A step that fails because of the server is a fact, because servers that need a key or a
    build step are part of the result. A step that fails because of a service raises.

    Args:
        target: The server.
        tools: What to use.
        now: Current time, for the age of the package.

    Raises:
        TargetError: A registry gave no answer.
        SandboxError: Docker cannot be used.
    """
    ref = _package(target)
    if ref is None:
        return Outcome({"package": "not an npm or PyPI package with an exact version"})
    label = Location("package")
    try:
        observations = check_package(ref, tools.registry, now)
    except RegistryError as exc:
        raise TargetError(str(exc)) from exc
    known = lookalike_of(str(ref.name), ref.ecosystem)
    if known:
        message = f"{ref.ecosystem} package {ref.name} looks like {known}"
        observations.append(Observation(MCP_LOOKALIKE, MCP_LOOKALIKE.severity, message))
    findings = [Finding(o.rule.rule_id, o.severity, o.message, label) for o in observations]
    if any(o.rule is MCP_MISSING for o in observations):
        return Outcome({"package": "missing"}, findings)
    facts: dict[str, object] = {"package": "found"}
    try:
        with tools.installer.installed(ref) as server:
            facts["install"] = "ok"
            facts["readme_pinned"], facts["readme_unpinned"] = install_pins(
                server.readme, str(ref.name)
            )
            findings += _source(server, tools, facts)
            arguments = _strings(target.listing.get("arguments"))
            findings += _definitions(server, target.name, arguments, tools, facts)
    except InstallError as exc:
        facts["install"] = str(exc)
    return Outcome(facts, findings)


def _package(target: Target) -> PackageRef | None:
    """The package, unless its name or version could mean something else to npm or pip."""
    kind, _, name = target.name.partition(":")
    ecosystem = _ECOSYSTEMS.get(kind)
    if ecosystem is None:
        return None
    separator = "@" if ecosystem is Ecosystem.NPM else "=="
    ref = parse_spec(f"{name}{separator}{target.version}", ecosystem)
    return ref if ref and ref.name == name and ref.version else None


def _source(server: Installed, tools: Tools, facts: dict[str, object]) -> list[Finding]:
    try:
        result = tools.search_source(server.code)
    except SourceScanError as exc:
        facts["source"] = str(exc)
        return []
    facts["source"] = "ok"
    prefix = f"{server.code}/"
    return [
        replace(f, location=replace(f.location, path=f.location.path.removeprefix(prefix)))
        for f in result.findings
    ]


def _definitions(
    server: Installed, name: str, arguments: list[str], tools: Tools, facts: dict[str, object]
) -> list[Finding]:
    if server.command is None:
        facts["introspection"] = "no program to start"
        return []
    try:
        started = replace(server, command=(*server.command, *arguments))
        servers = parse_capture(tools.ask_server(started, name), name)
    except (IntrospectionError, CaptureError) as exc:
        facts["introspection"] = str(exc)
        return []
    tools_found = [item for each in servers for item in each.items if item.kind == "tool"]
    facts["introspection"] = "ok"
    facts["description_lengths"] = [
        len(str(tool.definition.get("description") or "")) for tool in tools_found
    ]
    return analyse_servers(servers, "definitions")


def real_tools(client: httpx2.Client, settings: Settings, docker_options: list[str]) -> Tools:
    """The tools that use the network, Semgrep and Docker."""

    def search_source(directory: Path) -> ScanResult:
        return scan_source(directory, settings.semgrep_command, settings.semgrep_timeout)

    def ask_server(server: Installed, name: str) -> dict[str, object]:
        command = server.command or ()
        with sandboxed(server.root, command, server.image, options=server.options) as argv:
            return introspect(argv, name, settings.introspect_timeout)

    installer = Installer(tuple(docker_options))
    return Tools(HttpRegistry(client), installer, search_source, ask_server)


app = typer.Typer(help="Sweep of public MCP servers.", no_args_is_help=True)
_Database = Annotated[Path, typer.Option("--db", help="Database of the sweep.")]


@app.callback()
def main() -> None:
    """Collect a sample of public MCP servers and scan them."""
    configure_logging(LogLevel.INFO, json_output=False)


@app.command("list")
def list_command(
    registry_limit: Annotated[
        int, typer.Option(min=0, help="Servers to draw at random from the official registry.")
    ],
    npm_limit: Annotated[
        int, typer.Option(min=0, help="Packages to draw at random from npm's search.")
    ] = 0,
    npm_pool: Annotated[
        int, typer.Option(min=1, max=5000, help="Search results to draw the npm packages from.")
    ] = 1000,
    packages_only: Annotated[
        bool, typer.Option(help="Draw only registry servers that are npm or PyPI packages.")
    ] = True,
    seed: Annotated[int, typer.Option(help="Changes the random choice.")] = 0,
    db: _Database = DEFAULT_DATABASE,
) -> None:
    """Choose servers. Nothing is installed or started.

    Usage example: python -m sweep.mcp_registry_sweep list --registry-limit 300 --npm-limit 100
    """
    with (
        exit_on_error(),
        open_store(db) as store,
        httpx2.Client(timeout=TIMEOUT_SECONDS) as client,
    ):
        servers = list(registry_targets(client)) if registry_limit else []
        packages = [server for server in servers if not server.name.startswith("registry:")]
        kinds = Counter(kind for server in servers for kind in _strings(server.listing["kinds"]))
        logger.info("%d server(s) in the registry, by kind: %s", len(servers), dict(kinds))
        chosen = sample(packages if packages_only else servers, registry_limit, seed)
        if npm_limit:
            chosen += sample(npm_targets(client, npm_pool), npm_limit, seed)
        logger.info("%d new server(s) in %s", store.add(Source.MCP, chosen), db)


@app.command("scan")
def scan_command(
    limit: Annotated[int | None, typer.Option(min=1, help="Stop after so many servers.")] = None,
    docker_option: Annotated[
        list[str] | None,
        typer.Option(help="Option of `docker run` for npm and pip, e.g. for a proxy (repeatable)."),
    ] = None,
    db: _Database = DEFAULT_DATABASE,
) -> None:
    """Scan the servers that are not done yet. Can be interrupted and started again.

    Needs Docker with the images of sweep/install.py, and Semgrep (see
    MODELSENTRY_SEMGREP_COMMAND). Exits with code 1 if a server could not be examined; the
    next run tries it again.

    Usage example: python -m sweep.mcp_registry_sweep scan --limit 10
    """
    with (
        exit_on_error(),
        open_store(db) as store,
        httpx2.Client(timeout=TIMEOUT_SECONDS) as client,
    ):
        tools = real_tools(client, Settings(), docker_option or [])

        def examine(target: Target) -> Outcome:
            return scan_server(target, tools, datetime.now(UTC))

        failed = work_through(store, Source.MCP, examine, limit)
    if failed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
