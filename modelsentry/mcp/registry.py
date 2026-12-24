"""Asks npm, PyPI and OSV about packages. The only MCP module that uses the network.

Requests carry nothing but package names and versions. Answers are bounded in size and
time and treated as untrusted. Redirects are not followed, so an answer always comes from
one of the three hosts below. Endpoints were checked on 2026-12-23.
"""

import json
import re
from typing import Protocol
from urllib.parse import quote

import httpx2

from modelsentry.mcp.errors import RegistryError
from modelsentry.mcp.package_refs import Ecosystem
from modelsentry.models.limits import MIB

NPM_URL = "https://registry.npmjs.org"
PYPI_URL = "https://pypi.org/pypi"
OSV_URL = "https://api.osv.dev/v1/query"
MAX_RESPONSE_BYTES = 64 * MIB
"""npm returns the metadata of every version at once."""
TIMEOUT_SECONDS = 20.0
"""Longest wait for each step (connect, read) of a request."""

_MAX_PAGES = 20
_NOT_FOUND = 404
_OK = 200
_NAME = {
    Ecosystem.NPM: re.compile(r"(?:@[\w~-][\w.~-]*/)?[\w~-][\w.~-]*", re.ASCII),
    Ecosystem.PYPI: re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?", re.ASCII),
}


class Registry(Protocol):
    """What the package checks need to know; tests replace it with canned answers."""

    def package(self, ecosystem: Ecosystem, name: str) -> dict[str, object] | None:
        """Registry document of a package, or ``None`` if there is no such package."""

    def vulnerabilities(
        self, ecosystem: Ecosystem, name: str, version: str | None
    ) -> list[dict[str, object]]:
        """OSV records that affect a version, or any version if it is ``None``."""


class HttpRegistry:
    """The public registries.

    Args:
        client: HTTP client; its timeout applies to every request.
    """

    def __init__(self, client: httpx2.Client) -> None:
        """Use ``client`` for all requests; the caller closes it."""
        self._client = client

    def package(self, ecosystem: Ecosystem, name: str) -> dict[str, object] | None:
        """See :class:`Registry`.

        Raises:
            RegistryError: The name is invalid or the registry gave no usable answer.
        """
        if not _NAME[ecosystem].fullmatch(name):
            msg = f"not a valid {ecosystem} package name"
            raise RegistryError(msg)
        if ecosystem is Ecosystem.NPM:
            return request_json(self._client, "GET", f"{NPM_URL}/{quote(name, safe='@')}")
        return request_json(self._client, "GET", f"{PYPI_URL}/{quote(name)}/json")

    def vulnerabilities(
        self, ecosystem: Ecosystem, name: str, version: str | None
    ) -> list[dict[str, object]]:
        """See :class:`Registry`.

        Raises:
            RegistryError: OSV gave no usable or no complete answer.
        """
        query: dict[str, object] = {"package": {"name": name, "ecosystem": str(ecosystem)}}
        if version is not None:
            query["version"] = version
        records: list[dict[str, object]] = []
        for _ in range(_MAX_PAGES):
            answer = request_json(self._client, "POST", OSV_URL, query) or {}
            page = answer.get("vulns", [])
            if not isinstance(page, list) or not all(isinstance(item, dict) for item in page):
                msg = f"unexpected answer from {OSV_URL}"
                raise RegistryError(msg)
            records += page
            token = answer.get("next_page_token")
            if not token:
                return records
            query["page_token"] = token
        msg = f"{OSV_URL} returned more than {_MAX_PAGES} pages"
        raise RegistryError(msg)


def request_json(
    client: httpx2.Client, method: str, url: str, body: dict[str, object] | None = None
) -> dict[str, object] | None:
    """Ask for a JSON object of bounded size, without following redirects.

    Args:
        client: HTTP client; its timeout applies.
        method: HTTP method.
        url: Address, with its query.
        body: Object to send as JSON.

    Returns:
        The object, or ``None`` if the server says that there is nothing (status 404).

    Raises:
        RegistryError: There was no usable answer.
    """
    data = bytearray()
    try:
        with client.stream(method, url, json=body, follow_redirects=False) as response:
            if response.status_code == _NOT_FOUND:
                return None
            if response.status_code != _OK:
                msg = f"{url} answered with status {response.status_code}"
                raise RegistryError(msg)
            for chunk in response.iter_bytes():
                data += chunk
                if len(data) > MAX_RESPONSE_BYTES:
                    msg = f"{url} answered with more than {MAX_RESPONSE_BYTES} bytes"
                    raise RegistryError(msg)
    except httpx2.HTTPError as exc:
        msg = f"cannot reach {url}: {exc}"
        raise RegistryError(msg) from exc
    try:
        answer = json.loads(data)
    except (ValueError, RecursionError) as exc:
        msg = f"{url} did not answer with JSON"
        raise RegistryError(msg) from exc
    if not isinstance(answer, dict):
        msg = f"{url} did not answer with a JSON object"
        raise RegistryError(msg)
    return answer
