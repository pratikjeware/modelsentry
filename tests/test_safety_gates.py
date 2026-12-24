"""Project-specific safety gates (AGENTS.md section A.6).

1. No code path in the package may deserialise, load or render scanned input:
   ``pickle.load(s)``, ``Unpickler``, ``torch.load``, ``joblib.load``,
   ``keras.models.load_model``, ``numpy.load(..., allow_pickle=True)``,
   ``marshal.load(s)``, Jinja ``render``, ``eval`` or ``exec``. Checked here with an
   AST walk and in CI with the Semgrep rules in ``rules/semgrep/``.
2. Building the corpus never executes a payload (no canary file appears).
3. The corpus contains no network endpoint other than localhost.
"""

import ast
import re
from pathlib import Path

import pytest

from modelsentry.corpus.build import build_corpus
from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.payloads import CANARY_FILE

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "modelsentry"
SWEEP = ROOT / "sweep"

FORBIDDEN_ATTRIBUTE_CALLS = {
    ("pickle", "load"),
    ("pickle", "loads"),
    ("_pickle", "load"),
    ("_pickle", "loads"),
    ("marshal", "load"),
    ("marshal", "loads"),
    ("torch", "load"),
    ("joblib", "load"),
    ("models", "load_model"),
    ("keras", "load_model"),
}
FORBIDDEN_NAMES = {"Unpickler", "load_model", "eval", "exec", "render", "render_async"}
FORBIDDEN_IMPORTS = {
    "pickle": {"load", "loads", "Unpickler"},
    "_pickle": {"load", "loads", "Unpickler"},
    "marshal": {"load", "loads"},
    "torch": {"load"},
    "joblib": {"load"},
}


def _dotted_tail(node: ast.expr) -> tuple[str, str] | None:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute):
        return node.value.attr, node.attr
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id, node.attr
    return None


def _call_violation(node: ast.Call) -> str | None:
    tail = _dotted_tail(node.func)
    if tail in FORBIDDEN_ATTRIBUTE_CALLS:
        return ".".join(tail)
    name = node.func.attr if isinstance(node.func, ast.Attribute) else None
    if isinstance(node.func, ast.Name):
        name = node.func.id
    if name in FORBIDDEN_NAMES:
        return name
    if name == "load" and any(
        kw.arg == "allow_pickle" and not (isinstance(kw.value, ast.Constant) and not kw.value.value)
        for kw in node.keywords
    ):
        return "load(allow_pickle=...)"
    return None


def find_forbidden_calls(source: str) -> list[str]:
    """Return every forbidden call or import in ``source``."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and (violation := _call_violation(node)):
            found.append(violation)
        if (isinstance(node, ast.Name) and node.id == "Unpickler") or (
            isinstance(node, ast.Attribute) and node.attr == "Unpickler"
        ):
            found.append("Unpickler")
        if isinstance(node, ast.ImportFrom) and node.module in FORBIDDEN_IMPORTS:
            banned = FORBIDDEN_IMPORTS[node.module]
            found.extend(
                f"from {node.module} import {a.name}" for a in node.names if a.name in banned
            )
    return found


@pytest.mark.parametrize(
    "snippet",
    [
        "import pickle\npickle.load(f)",
        "import pickle\npickle.loads(b)",
        "import _pickle\n_pickle.loads(b)",
        "pickle.Unpickler(f).load()",
        "class U(Unpickler): pass\nU(f)",
        "import torch\ntorch.load(p)",
        "import joblib\njoblib.load(p)",
        "keras.models.load_model(p)",
        "tf.keras.models.load_model(p)",
        "from keras.models import load_model\nload_model(p)",
        "numpy.load(p, allow_pickle=True)",
        "np.load(p, allow_pickle=flag)",
        "marshal.loads(b)",
        "env.from_string(t).render()",
        "eval(text)",
        "exec(code)",
        "from pickle import loads",
        "from torch import load",
    ],
)
def test_checker_catches_forbidden_calls(snippet: str) -> None:
    assert find_forbidden_calls(snippet)


@pytest.mark.parametrize(
    "snippet",
    [
        "pickle.dumps(obj)",
        "marshal.dumps(code)",
        "np.load(p, allow_pickle=False)",
        "np.load(p)",
        "env.parse(template)",
        "json.loads(text)",
        "from pickle import dumps",
    ],
)
def test_checker_allows_safe_calls(snippet: str) -> None:
    assert find_forbidden_calls(snippet) == []


@pytest.mark.parametrize(
    "path",
    sorted([*PACKAGE.rglob("*.py"), *SWEEP.glob("*.py")]),
    ids=lambda p: str(p.relative_to(ROOT)),
)
def test_package_never_loads_or_renders_input(path: Path) -> None:
    assert find_forbidden_calls(path.read_text(encoding="utf-8")) == []


def test_building_the_corpus_executes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    build_corpus(all_samples(), tmp_path / "corpus", force=False)
    assert not (tmp_path / CANARY_FILE).exists()
    assert not list(tmp_path.rglob(CANARY_FILE))


def test_corpus_contains_only_localhost_urls() -> None:
    url = re.compile(rb"https?://([^/'\"\s]+)")
    hosts = {match.group(1) for s in all_samples() for match in url.finditer(s.build())}
    assert hosts <= {b"127.0.0.1:9"}
