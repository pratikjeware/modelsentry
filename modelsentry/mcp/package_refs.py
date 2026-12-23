"""Works out which npm and PyPI packages a configured MCP server downloads and runs.

Most stdio servers are started through a package runner such as ``npx`` or ``uvx``, often
wrapped in ``cmd /c`` or ``sh -c``. This module reads such command lines without running
them. Options that take a value must be known, or the value would be mistaken for the
package; they were checked against npm 10.9.9, uv 0.11.32 and pipx 1.22.0.

Container images (``docker run``) and scripts in the local file system are not packages and
give no result.
"""

import re
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum


class Ecosystem(StrEnum):
    """Package registry, spelled as in the OSV database."""

    NPM = "npm"
    PYPI = "PyPI"


@dataclass(frozen=True, slots=True)
class PackageRef:
    """One package a command line runs.

    Attributes:
        ecosystem: Registry the runner uses.
        spec: The package argument as written.
        name: Package name; ``None`` if the code comes from a URL or repository.
        version: Exact version, or full commit hash of a repository; ``None`` when the
            registry or repository decides what runs.
    """

    ecosystem: Ecosystem
    spec: str
    name: str | None
    version: str | None


@dataclass(frozen=True, slots=True)
class _Runner:
    """How one package runner reads its arguments.

    Attributes:
        words: Program and subcommands, e.g. ``("uv", "tool", "run")``.
        ecosystem: Registry it installs from.
        package: Options naming the package; the first positional is then a command.
        extra: Options naming further packages to install.
        values: Other options that take a value.
        positional: Whether the first positional names the package.
    """

    words: tuple[str, ...]
    ecosystem: Ecosystem
    package: frozenset[str]
    extra: frozenset[str]
    values: frozenset[str]
    positional: bool = True


_NPM_PACKAGE = frozenset({"-p", "--package"})
_CALL = frozenset({"-c", "--call"})
_NPM_VALUES = _CALL | frozenset(
    {"-w", "--workspace", "--registry", "--userconfig", "--cache", "--prefix", "-C", "--dir"}
    | {"--loglevel", "--node-options", "--script-shell", "--scope", "--otp"}
)
_UV_VALUES = frozenset(
    {"--with-editable", "--with-requirements", "-c", "--constraints", "-b", "--build-constraints"}
    | {"--overrides", "--env-file", "--python-platform", "--torch-backend", "--index"}
    | {"--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links"}
    | {"--index-strategy", "--keyring-provider", "-P", "--upgrade-package", "--upgrade-group"}
    | {"--resolution", "--prerelease", "--fork-strategy", "--exclude-newer"}
    | {"--exclude-newer-package", "--no-sources-package", "--reinstall-package", "--link-mode"}
    | {"-C", "--config-setting", "--config-settings-package", "--no-build-isolation-package"}
    | {"--no-build-package", "--no-binary-package", "--cache-dir", "--refresh-package", "-p"}
    | {"--python", "--color", "--allow-insecure-host", "--directory", "--project"}
    | {"--config-file", "--extra", "--group", "--package", "-m", "--module", "-s", "--script"}
)
_WITH = frozenset({"-w", "--with"})
_NONE: frozenset[str] = frozenset()


def _npm(*words: str) -> _Runner:
    return _Runner(words, Ecosystem.NPM, _NPM_PACKAGE, _NONE, _NPM_VALUES)


_RUNNERS = (
    _npm("npx"),
    _npm("npm", "exec"),
    _npm("npm", "x"),
    _npm("pnpx"),
    _npm("pnpm", "dlx"),
    _npm("yarn", "dlx"),
    _npm("bunx"),
    _npm("bun", "x"),
    _Runner(("uvx",), Ecosystem.PYPI, frozenset({"--from"}), _WITH, _UV_VALUES),
    _Runner(("uv", "tool", "run"), Ecosystem.PYPI, frozenset({"--from"}), _WITH, _UV_VALUES),
    _Runner(("uv", "run"), Ecosystem.PYPI, _NONE, _WITH, _UV_VALUES, positional=False),
    _Runner(
        ("pipx", "run"),
        Ecosystem.PYPI,
        frozenset({"--spec"}),
        frozenset({"--with"}),
        frozenset({"--python", "--fetch-python", "--python-args", "--pip-args", "-i"})
        | frozenset({"--index-url"}),
    ),
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "fish"})
_PREFIXES = frozenset({"env", "exec", "command", "nohup", "sudo"})
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_SEPARATORS = re.compile(r"[;&|()<>]+")
_EXTENSION = re.compile(r"\.(?:exe|cmd|bat|ps1)$")

_LOCAL = re.compile(r"\.{0,2}[/\\]|~|[a-zA-Z]:[/\\]|file:|\.{1,2}$")
_REMOTE = re.compile(r"(?:git\+|https?:|git:|ssh:|git@|github:|gitlab:|bitbucket:|gist:)")
_GITHUB_SHORT = re.compile(r"[\w.-]+/[\w.-]+(?:#.*)?$")
_COMMIT = re.compile(r"[@#](?:commit=)?([0-9a-f]{40})(?![0-9a-f])")
_NPM_SPEC = re.compile(r"(?:[^@]+@npm:)?(?P<name>@?[^@]+)(?:@(?P<version>.*))?$", re.DOTALL)
_NPM_EXACT = re.compile(r"[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)$")
_PY_SPEC = re.compile(r"(?P<name>[A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(?P<rest>.*)$", re.DOTALL)
_PY_EXACT = re.compile(r"(?:===?|@)\s*v?(\d[0-9A-Za-z.!+_-]*)$")


def package_refs(command: str, args: Sequence[str]) -> tuple[PackageRef, ...]:
    """Packages that a command line downloads and runs.

    Args:
        command: The program.
        args: Its arguments.

    Example:
        >>> package_refs("npx", ["-y", "@scope/server@1.2.3", "/data"])[0].version
        '1.2.3'
    """
    found: dict[PackageRef, None] = {}
    pending = [[command, *args]]
    if any(char.isspace() for char in command):
        pending += [[*words, *args] for words in _shell_commands(command)]
    while pending:
        argv = pending.pop(0)
        if not argv:
            continue
        program = _program(argv[0])
        if program == "cmd":
            pending += _after_cmd(argv[1:])
        elif program in _PREFIXES or _ASSIGNMENT.match(argv[0]):
            pending.append(_after_prefix(argv[1:]))
        elif program in _SHELLS:
            pending += _after_shell(argv[1:])
        else:
            refs, calls = _run(program, argv[1:])
            found |= dict.fromkeys(refs)
            pending += [words for call in calls for words in _shell_commands(call)]
    return tuple(found)


def _program(path: str) -> str:
    return _EXTENSION.sub("", re.split(r"[/\\]", path)[-1].casefold())


def _shell_commands(text: str) -> list[list[str]]:
    """Split a shell command line into its simple commands; quoting errors end the list."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    commands: list[list[str]] = [[]]
    try:
        for token in lexer:
            if _SEPARATORS.fullmatch(token):
                commands.append([])
            else:
                commands[-1].append(token)
    except ValueError:  # unbalanced quote: the shell would refuse the text as well
        return commands[:-1]
    return commands


def _after_cmd(args: list[str]) -> list[list[str]]:
    for index, arg in enumerate(args):
        if arg.casefold() in {"/c", "/k"}:
            # cmd.exe joins the rest and interprets it as one line.
            return _shell_commands(" ".join(args[index + 1 :]).replace("\\", "\\\\"))
    return []


def _after_shell(args: list[str]) -> list[list[str]]:
    for index, arg in enumerate(args[:-1]):
        if re.fullmatch(r"-[a-z]*c", arg):
            return _shell_commands(args[index + 1])
    return []


def _after_prefix(args: list[str]) -> list[str]:
    start = 0
    while start < len(args) and (args[start].startswith("-") or _ASSIGNMENT.match(args[start])):
        start += 1
    return args[start:]


def _run(program: str, args: list[str]) -> tuple[list[PackageRef], list[str]]:
    """Read the arguments of a package runner: packages, and shell text it is told to run."""
    for runner in _RUNNERS:
        if runner.words[0] != program:
            continue
        options, positionals = _split(args, runner)
        depth = len(runner.words) - 1
        if tuple(positionals[:depth]) != runner.words[1:]:
            continue
        chosen = [value for option, value in options if option in runner.package]
        calls = [value for option, value in options if option in _CALL & runner.values]
        if not chosen and runner.positional and not _is_call(runner, calls):
            chosen = positionals[depth : depth + 1]
        chosen += [value for option, value in options if option in runner.extra]
        specs = [spec for value in chosen for spec in _specs(value, runner.ecosystem)]
        refs = [ref for spec in specs if (ref := parse_spec(spec, runner.ecosystem))]
        return refs, calls if runner.ecosystem is Ecosystem.NPM else []
    return [], []


def _is_call(runner: _Runner, calls: list[str]) -> bool:
    return runner.ecosystem is Ecosystem.NPM and bool(calls)


def _specs(value: str, ecosystem: Ecosystem) -> list[str]:
    """``uvx --with a,b`` names two packages."""
    if ecosystem is Ecosystem.NPM or "[" in value:
        return [value]
    return [part.strip() for part in value.split(",") if part.strip()]


def _split(args: list[str], runner: _Runner) -> tuple[list[tuple[str, str]], list[str]]:
    """Options with values, and positionals up to and including the program that is run."""
    takes_value = runner.package | runner.extra | runner.values
    options: list[tuple[str, str]] = []
    positionals: list[str] = []
    items: Iterator[str] = iter(args)
    literal = False
    for arg in items:
        if len(positionals) == len(runner.words):
            break  # everything after the program belongs to the program
        if literal or not arg.startswith("-") or arg == "-":
            positionals.append(arg)
            continue
        if arg == "--":
            literal = True
            continue
        name, equals, value = arg.partition("=")
        if name in takes_value:
            options.append((name, value if equals else next(items, "")))
        elif not arg.startswith("--") and arg[:2] in takes_value:
            options.append((arg[:2], arg[2:]))
    return options, positionals


def parse_spec(spec: str, ecosystem: Ecosystem) -> PackageRef | None:
    """Split a package argument into name and exact version.

    Args:
        spec: For example ``"@scope/name@1.2.3"``, ``"name[extra]==1.0"`` or a Git URL.
        ecosystem: Which syntax to use.

    Returns:
        ``None`` for a local path and for an empty or malformed argument.

    Example:
        >>> parse_spec("mcp-server-git", Ecosystem.PYPI).version is None
        True
    """
    spec = spec.strip()
    if not spec or _LOCAL.match(spec):
        return None
    _, at, url = spec.partition("@")
    remote = _REMOTE.match(spec) or (at and _REMOTE.match(url.strip()))
    if remote or (ecosystem is Ecosystem.NPM and _GITHUB_SHORT.match(spec) and spec[0] != "@"):
        commit = _COMMIT.search(spec)
        return PackageRef(ecosystem, spec, None, commit.group(1) if commit else None)
    if ecosystem is Ecosystem.NPM:
        match = _NPM_SPEC.match(spec)
        exact = _NPM_EXACT.match(match["version"] or "") if match else None
    else:
        match = _PY_SPEC.match(spec)
        exact = _PY_EXACT.match(match["rest"]) if match else None
    if match is None:
        return None
    return PackageRef(ecosystem, spec, match["name"], exact.group(1) if exact else None)
