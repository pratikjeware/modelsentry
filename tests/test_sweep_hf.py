"""Tests for the Hugging Face sweep, with a Hub that consists of corpus samples."""

import shutil
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

import httpx2
import pytest
from huggingface_hub import ModelInfo, close_session, constants, set_client_factory
from huggingface_hub.utils._http import default_client_factory
from typer.testing import CliRunner

from modelsentry.models.scanner import Scanner
from sweep import hf_sweep
from sweep.hf_sweep import Caps, PublicHub, Sort, list_targets, scan_model
from sweep.store import Outcome, Source, State, SweepError, Target, TargetError, open_store

MODEL: Callable[..., ModelInfo] = ModelInfo  # its constructor has no annotations


@dataclass
class FakeHub:
    """Serves local files, and remembers what was downloaded and where to."""

    files: dict[str, Path]
    error: Exception | None = None
    downloads: list[str] = field(default_factory=list)
    copies: list[Path] = field(default_factory=list)

    def models(self, sort: Sort, limit: int) -> Iterable[ModelInfo]:
        """Three models with the same files."""
        assert sort is Sort.DOWNLOADS
        siblings = [{"rfilename": name} for name in [*self.files, "README.md"]]
        for number in range(min(limit, 3)):
            info: ModelInfo = MODEL(
                id=f"org/m{number}", sha="abc", siblings=siblings, downloads=7, gated=False
            )
            yield info
        if self.error:
            raise self.error

    def size(self, repo: str, path: str, revision: str) -> int | None:
        """Size of the local file."""
        assert (repo, revision) == ("org/m0", "abc")
        return None if path.startswith("unknown") else self.files[path].stat().st_size

    def download(self, repo: str, path: str, revision: str, directory: Path) -> Path:
        """Copy the local file."""
        assert (repo, revision) == ("org/m0", "abc")
        if self.error:
            raise self.error
        self.downloads.append(path)
        self.copies.append(Path(shutil.copy(self.files[path], directory / "blob")))
        return self.copies[-1]


@pytest.fixture
def files(built_corpus: Path) -> dict[str, Path]:
    (bad,) = built_corpus.glob("malicious/torch-zip/MAL-PT-001_*")
    (good,) = built_corpus.glob("benign/torch-zip/BEN-PT-001_*")
    return {"sub/a.pt": good, "pytorch_model.bin": bad, "model.safetensors": good}


def scan(hub: FakeHub, caps: Caps | None = None, **listing: object) -> Outcome:
    target = Target("org/m0", "abc", {"files": [*hub.files], "gated": False, **listing})
    return scan_model(target, hub, Scanner(), caps or Caps())


def test_listing_keeps_model_files(files: dict[str, Path]) -> None:
    first, second = list_targets(FakeHub(files), Sort.DOWNLOADS, 2)
    assert (first.name, first.version, second.name) == ("org/m0", "abc", "org/m1")
    assert first.listing == {
        "downloads": 7,
        "modified": None,
        "gated": False,
        "files": ["model.safetensors", "pytorch_model.bin", "sub/a.pt"],
        "file_count": 3,
    }


def test_incomplete_listing_is_an_error(files: dict[str, Path]) -> None:
    with pytest.raises(SweepError, match="cannot list models: down"):
        list_targets(FakeHub(files, httpx2.ConnectError("down")), Sort.DOWNLOADS, 5)


def test_pickle_files_are_scanned_and_deleted(files: dict[str, Path]) -> None:
    hub = FakeHub(files)
    outcome = scan(hub)
    assert hub.downloads == ["sub/a.pt", "pytorch_model.bin"]
    assert not any(copy.exists() for copy in hub.copies)
    assert outcome.facts == {
        "scanned": [
            {"path": path, "size": files[path].stat().st_size, "format": "torch-zip"}
            for path in hub.downloads
        ],
        "skipped": [],
    }
    assert {finding.location.path for finding in outcome.findings} == {"pytorch_model.bin"}
    assert "MS-PKL-001" in {finding.rule_id for finding in outcome.findings}


def test_large_and_surplus_files_are_not_downloaded(files: dict[str, Path]) -> None:
    hub = FakeHub({"unknown.bin": files["sub/a.pt"], **files, "z.pkl": files["sub/a.pt"]})
    outcome = scan(hub, Caps(file_bytes=1, files=3))
    size = files["sub/a.pt"].stat().st_size
    assert hub.downloads == []
    assert outcome.facts["skipped"] == [
        {"path": "unknown.bin", "size": None, "reason": "unknown size"},
        {"path": "sub/a.pt", "size": size, "reason": "too large"},
        {
            "path": "pytorch_model.bin",
            "size": files["pytorch_model.bin"].stat().st_size,
            "reason": "too large",
        },
        {"path": "z.pkl", "reason": "too many files"},
    ]


def test_gated_models_are_not_downloaded(files: dict[str, Path]) -> None:
    hub = FakeHub(files)
    outcome = scan(hub, gated=True)
    assert hub.downloads == []
    assert outcome.facts["skipped"] == [
        {"path": "sub/a.pt", "reason": "gated"},
        {"path": "pytorch_model.bin", "reason": "gated"},
    ]


def test_failed_download(files: dict[str, Path]) -> None:
    with pytest.raises(TargetError, match=r"sub/a\.pt: connection lost"):
        scan(FakeHub(files, OSError("connection lost")))


def test_commands(files: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hub = FakeHub(files)
    monkeypatch.setattr(hf_sweep, "PublicHub", lambda: hub)
    database = tmp_path / "s.db"
    run = CliRunner().invoke
    assert run(hf_sweep.app, ["list", "--limit", "1", "--db", str(database)]).exit_code == 0
    assert run(hf_sweep.app, ["scan", "--db", str(database)]).exit_code == 0
    with open_store(database) as store:
        assert [record.state for record in store.records(Source.HUGGING_FACE)] == [State.DONE]
        assert store.findings(Source.HUGGING_FACE)
    options = ["list", "--limit", "2", "--pool", "3", "--db", str(database)]
    assert run(hf_sweep.app, options).exit_code == 0
    hub.error = OSError("down")
    assert run(hf_sweep.app, ["scan", "--db", str(database)]).exit_code == 1
    assert run(hf_sweep.app, options).exit_code == 2


def test_real_client_asks_for_what_is_used(
    files: dict[str, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The calls match the installed huggingface_hub, over a mock transport."""
    content = files["sub/a.pt"].read_bytes()
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        if request.url.path == "/api/models":
            siblings = [{"rfilename": "a.pt"}]
            return httpx2.Response(
                200, json=[{"id": "org/m0", "sha": "a" * 40, "siblings": siblings}]
            )
        headers = {
            "etag": '"e"',
            "x-repo-commit": "a" * 40,
            "content-length": str(len(content)),
        }
        body = b"" if request.method == "HEAD" else content
        return httpx2.Response(200, headers=headers, content=body)

    client = httpx2.Client(transport=httpx2.MockTransport(handler), follow_redirects=True)
    set_client_factory(lambda: client)
    try:
        hub = PublicHub()
        (found,) = hub.models(Sort.MODIFIED, 5)
        size = hub.size("org/m0", "a.pt", "a" * 40)
        copy = hub.download("org/m0", "a.pt", "a" * 40, tmp_path)
    finally:
        close_session()
        set_client_factory(default_client_factory)
    (query,) = [request.url.params for request in seen if request.url.path == "/api/models"]
    assert (query["sort"], query["limit"]) == ("lastModified", "5")
    assert set(query.get_list("expand")) == {
        "downloads",
        "gated",
        "lastModified",
        "sha",
        "siblings",
    }
    assert found.siblings is not None
    assert found.siblings[0].rfilename == "a.pt"
    assert size == len(content)
    assert copy.read_bytes() == content
    assert constants.HF_HUB_DISABLE_XET
