"""Finds install instructions for a package in its README.

The README decides which version most users run: they copy ``npx -y some-server`` into their
client configuration, and from then on every start may fetch a new release.
"""

import json
import re
import shlex
from collections.abc import Iterator

from modelsentry.mcp.package_refs import package_refs

_CONFIGURATION = re.compile(
    r'"command"\s*:\s*"([^"\\\n]{1,200})"\s*,\s*"args"\s*:\s*(\[[^\[\]]{0,4000}\])'
)
_COMMAND_LINE = re.compile(
    r"^(?:[ \t>]{0,20}(?:\$ )?|[^\n]{0,300}? -- )"
    r"((?:npx|pnpx|bunx|uvx|pnpm dlx|yarn dlx|npm exec|uv tool run|pipx run) [^\n]{1,1000})$",
    re.MULTILINE,
)


def install_pins(text: str, package: str) -> tuple[int, int]:
    r"""Count the instructions that start ``package``, with and without an exact version.

    Reads client configurations (``"command"`` followed by ``"args"``) and command lines
    that stand on a line of their own or follow ``--``, as in ``claude mcp add``.

    Args:
        text: The README.
        package: Name of the package. Instructions for other packages are not counted.

    Returns:
        Numbers of pinned and of unpinned instructions.

    Example:
        >>> install_pins("npx -y srv\n$ npx srv@1.2.3 /data\nnpx other", "srv")
        (1, 1)
    """
    pinned = unpinned = 0
    for command, *arguments in _commands(text):
        for ref in package_refs(command, arguments):
            if (ref.name or "").casefold() == package.casefold():
                pinned += ref.version is not None
                unpinned += ref.version is None
    return pinned, unpinned


def _commands(text: str) -> Iterator[list[str]]:
    for match in _CONFIGURATION.finditer(text):
        try:
            arguments = json.loads(match[2])
        except ValueError:
            continue  # an example with "..." or comments
        if all(isinstance(argument, str) for argument in arguments):
            yield [match[1], *arguments]
    for match in _COMMAND_LINE.finditer(text.replace("\r\n", "\n")):
        try:
            yield shlex.split(match[1], comments=True)
        except ValueError:
            continue  # prose with an apostrophe
