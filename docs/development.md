# Development

Read [AGENTS.md](https://github.com/pratikjeware/modelsentry/blob/main/AGENTS.md)
first: it defines the code standards, quality gates and Definition of Done that every
change must meet.

## Setup

```bash
uv sync
uv run pre-commit install --hook-type pre-commit --hook-type pre-push
```

Semgrep and gitleaks are run as standalone tools (they are not Python
dependencies): pre-commit fetches gitleaks itself, and Semgrep runs through
`uvx semgrep==1.188.0`.

## Quality gates

Run the full set locally before pushing; CI (`.github/workflows/ci.yml`) runs the same.

| Gate | Command |
|---|---|
| Format | `uv run ruff format --check .` |
| Lint (incl. C90 complexity <= 10) | `uv run ruff check .` |
| Types | `uv run mypy` (strict, package + tests) |
| Dependencies | `uv run deptry .` |
| Tests + coverage (>= 85%, branch) | `uv run pytest --cov=modelsentry --cov-branch --cov-fail-under=85` |
| Bandit (medium+) | `uv run bandit -c pyproject.toml -r modelsentry -ll` |
| Semgrep project rules | `uvx semgrep==1.188.0 --test rules/semgrep` and `uvx semgrep==1.188.0 scan --error --config rules/semgrep/forbidden-loaders.yaml modelsentry` |
| Semgrep `p/python` (high) | `uvx semgrep==1.188.0 scan --error --severity ERROR --config p/python modelsentry` |
| Dependency audit | `uv export --all-groups --no-emit-project --format requirements-txt > /tmp/req.txt && uv run pip-audit --strict --disable-pip -r /tmp/req.txt` |
| Secrets | `gitleaks git --redact .` |
| Docs | `uv run mkdocs build --strict` |
| Corpus | `uv run modelsentry corpus build --out /tmp/c --force && uv run modelsentry corpus verify --dir /tmp/c` |

Doctests in `modelsentry/` run as part of `pytest`.

## Project-specific safety gates

- `tests/test_safety_gates.py` walks the AST of every module in `modelsentry/` and
  fails on `pickle.load(s)`, `Unpickler`, `torch.load`, `joblib.load`,
  `load_model`, `numpy.load(allow_pickle=...)`, `marshal.load(s)`, `render`, `eval`
  or `exec`. The same policy runs as Semgrep rules (`rules/semgrep/forbidden-loaders.yaml`,
  self-tested by `semgrep --test` against `rules/semgrep/forbidden-loaders.py`).
- The same test file asserts that building the corpus creates no canary file and that
  the corpus contains no URL other than `127.0.0.1:9`.

## Adding a corpus sample

1. Pick the format module in `modelsentry/corpus/` (or add one; keep it pure: return
   `bytes`, no I/O). Verify the format against the official spec or the writer's
   source and note the version checked in the module docstring.
2. Use only payloads from `modelsentry/corpus/payloads.py`. Never add a real command,
   credential or non-localhost endpoint.
3. Append a `Sample` in `modelsentry/corpus/catalogue.py`. IDs are assigned in order
   per prefix; **append** to a list so existing IDs never change.
4. Add a validation test proving the sample does what its label says without running
   it (see `tests/unpickle_harness.py` for pickles).
5. Regenerate the reference page:
   `uv run modelsentry corpus catalogue --output docs/reference/corpus.md`
   (the pre-commit hook and a test enforce this).
6. Update [Evaluation](evaluation.md) counts if they changed and add a CHANGELOG entry.

## Project layout

```text
modelsentry/            package
  cli.py config.py log.py errors.py
  corpus/               safe corpus generator (M0)
rules/semgrep/          project Semgrep rules + rule tests
tests/                  pytest suite (+ recording unpickler harness)
docs/                   MkDocs site (this documentation)
corpus/generated/       build output (git-ignored)
```
