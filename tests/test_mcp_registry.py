"""Tests for the registry client, over a mock HTTP transport."""

import json
from collections.abc import Callable

import httpx2
import pytest

from modelsentry.mcp import registry as registry_module
from modelsentry.mcp.errors import RegistryError
from modelsentry.mcp.package_refs import Ecosystem
from modelsentry.mcp.registry import HttpRegistry

NPM, PYPI = Ecosystem.NPM, Ecosystem.PYPI


def registry(handler: Callable[[httpx2.Request], httpx2.Response]) -> HttpRegistry:
    return HttpRegistry(httpx2.Client(transport=httpx2.MockTransport(handler)))


@pytest.mark.parametrize(
    ("ecosystem", "name", "url"),
    [
        (NPM, "pkg", "https://registry.npmjs.org/pkg"),
        (NPM, "@s/pkg", "https://registry.npmjs.org/@s%2Fpkg"),
        (PYPI, "a.b_c", "https://pypi.org/pypi/a.b_c/json"),
    ],
)
def test_package_urls(ecosystem: Ecosystem, name: str, url: str) -> None:
    seen: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(str(request.url))
        return httpx2.Response(200, json={"name": "x"})

    assert registry(handler).package(ecosystem, name) == {"name": "x"}
    assert seen == [url]


@pytest.mark.parametrize("name", ["..", "a/b", "@s/..", "a?b", "a b", "", "@/x", "a\n"])
def test_invalid_names_are_not_requested(name: str) -> None:
    for ecosystem in Ecosystem:
        with pytest.raises(RegistryError, match="not a valid"):
            registry(lambda _: httpx2.Response(200, json={})).package(ecosystem, name)


def test_missing_package() -> None:
    assert registry(lambda _: httpx2.Response(404)).package(NPM, "pkg") is None


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx2.Response(500), "status 500"),
        (httpx2.Response(302, headers={"location": "https://evil.test"}), "status 302"),
        (httpx2.Response(200, text="<html>"), "did not answer with JSON"),
        (httpx2.Response(200, json=[]), "did not answer with a JSON object"),
        (httpx2.Response(200, text="x" * 101), "more than 100 bytes"),
    ],
)
def test_unusable_answers(
    response: httpx2.Response, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(registry_module, "MAX_RESPONSE_BYTES", 100)
    with pytest.raises(RegistryError, match=message):
        registry(lambda _: response).package(NPM, "pkg")


def test_network_failure() -> None:
    def handler(_: httpx2.Request) -> httpx2.Response:
        msg = "timed out"
        raise httpx2.ConnectTimeout(msg)

    with pytest.raises(RegistryError, match=r"cannot reach .*timed out"):
        registry(handler).package(NPM, "pkg")


def test_vulnerabilities_follow_pages() -> None:
    bodies: list[dict[str, object]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        bodies.append(json.loads(request.content))
        if "page_token" in bodies[-1]:
            return httpx2.Response(200, json={"vulns": [{"id": "B"}]})
        return httpx2.Response(200, json={"vulns": [{"id": "A"}], "next_page_token": "t"})

    assert registry(handler).vulnerabilities(PYPI, "pkg", "1.0") == [{"id": "A"}, {"id": "B"}]
    package = {"package": {"name": "pkg", "ecosystem": "PyPI"}}
    query = {**package, "version": "1.0"}
    assert bodies == [query, {**query, "page_token": "t"}]
    registry(handler).vulnerabilities(PYPI, "pkg", None)
    assert bodies[2] == package


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"vulns": {}}, "unexpected answer"),
        ({"vulns": ["x"]}, "unexpected answer"),
        ({"next_page_token": "again"}, "more than 20 pages"),
    ],
)
def test_vulnerabilities_reject_bad_answers(answer: dict[str, object], message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        registry(lambda _: httpx2.Response(200, json=answer)).vulnerabilities(NPM, "pkg", "1")


def test_no_vulnerabilities() -> None:
    assert registry(lambda _: httpx2.Response(200, json={})).vulnerabilities(NPM, "p", "1") == []
