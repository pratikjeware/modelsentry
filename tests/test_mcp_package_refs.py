"""Tests for finding the packages behind a server's command line."""

import pytest

from modelsentry.mcp.package_refs import Ecosystem, package_refs, parse_spec


def found(command: str, *args: str) -> list[tuple[str | None, str | None]]:
    return [(ref.name, ref.version) for ref in package_refs(command, args)]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (["npx", "-y", "pkg", "other@1.0.0"], [("pkg", None)]),
        (["npx", "pkg@1.2.3-beta.1"], [("pkg", "1.2.3-beta.1")]),
        (["npx", "@s/pkg@latest"], [("@s/pkg", None)]),
        (["npx", "@s/pkg@^1.2.3"], [("@s/pkg", None)]),
        (["npx", "@s/pkg@=1.2.3"], [("@s/pkg", "1.2.3")]),
        (["npx", "alias@npm:real@1.0.0"], [("real", "1.0.0")]),
        (["npx", "--package=a@1.0.0", "-p", "b", "cmd"], [("a", "1.0.0"), ("b", None)]),
        (["npx", "-pa", "cmd"], [("a", None)]),
        (["npx", "--registry", "https://r.test", "--", "pkg"], [("pkg", None)]),
        (["npx", "-c", "npx inner && uvx second"], [("inner", None), ("second", None)]),
        (["npm", "--yes", "exec", "--", "pkg"], [("pkg", None)]),
        (["npm", "x", "pkg"], [("pkg", None)]),
        (["pnpm", "dlx", "pkg"], [("pkg", None)]),
        (["yarn", "dlx", "pkg"], [("pkg", None)]),
        (["bunx", "--bun", "pkg"], [("pkg", None)]),
        (["bun", "x", "pkg"], [("pkg", None)]),
        (["uvx", "--python", "3.12", "pkg==1.0", "--flag"], [("pkg", "1.0")]),
        (["uvx", "pkg@0.6.2"], [("pkg", "0.6.2")]),
        (["uvx", "pkg@latest"], [("pkg", None)]),
        (["uvx", "--from", "pkg[cli]>=1", "cmd"], [("pkg", None)]),
        (["uvx", "--with", "a==1,b", "pkg"], [("pkg", None), ("a", "1"), ("b", None)]),
        (["uv", "tool", "run", "pkg"], [("pkg", None)]),
        (["uv", "--directory", "/srv", "run", "--with", "a", "server.py"], [("a", None)]),
        (["pipx", "run", "--spec", "pkg==1.0", "cmd"], [("pkg", "1.0")]),
        (["cmd", "/c", "npx", "-y", "pkg"], [("pkg", None)]),
        (["C:\\Windows\\cmd.exe", "/C", "npx.cmd -y pkg"], [("pkg", None)]),
        (["C:\\Program Files\\nodejs\\npx.cmd", "pkg"], [("pkg", None)]),
        (["/bin/bash", "-lc", "cd /srv;; A=1 exec npx pkg;"], [("pkg", None)]),
        (["bash", "-lc", "cd /srv; npx pkg | tee log"], [("pkg", None)]),
        (["env", "A=1", "npx", "pkg"], [("pkg", None)]),
        (["npx -y pkg"], [("pkg", None)]),
        (["npx", "github:user/repo"], [(None, None)]),
        (["npx", "user/repo"], [(None, None)]),
        (["uvx", "--from", f"git+https://h.test/r@{'a' * 40}", "cmd"], [(None, "a" * 40)]),
        (["uvx", "--from", "pkg @ https://h.test/p.whl", "cmd"], [(None, None)]),
        (["npx", "./local"], []),
        (["npx"], []),
        (["npx", "-p"], []),
        (["npm", "start"], []),
        (["cmd"], []),
        (["cmd", "run.bat"], []),
        (["bash", "-x", "script.sh", "a"], []),
        (["bash", "script.sh"], []),
        (["bash", "-c", "npx 'pkg"], []),
        (["node", "server.js"], []),
        ([""], []),
        (["uvx", "[bad]"], []),
        (["npx", "@"], []),
    ],
)
def test_command_lines(line: list[str], expected: list[tuple[str | None, str | None]]) -> None:
    assert found(*line) == expected


def test_spec_keeps_the_text_as_written() -> None:
    ref = parse_spec(" pkg ==1.0 ", Ecosystem.PYPI)
    assert ref is not None
    assert (ref.spec, ref.name, ref.version) == ("pkg ==1.0", "pkg", "1.0")


def test_deeply_wrapped_command_ends() -> None:
    assert found(*["env"] * 20_000, "npx", "pkg") == [("pkg", None)]
