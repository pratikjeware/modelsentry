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
| Tests + coverage (>= 85%, branch) | `uv run pytest --cov --cov-branch --cov-fail-under=85` |
| Bandit (medium+) | `uv run bandit -c pyproject.toml -r modelsentry sweep -ll` |
| Semgrep project rules | `uvx semgrep==1.188.0 --test rules/semgrep` and `uvx semgrep==1.188.0 scan --error --config rules/semgrep/forbidden-loaders.yaml modelsentry sweep` |
| Sandbox tests (need Docker) | `docker pull` the images named in `modelsentry/config.py` and `sweep/install.py`, `docker build --tag modelsentry-sandbox - < modelsentry/mcp/Dockerfile.sandbox`, then `uv run pytest -m docker` |
| Semgrep rules for MCP servers | `uvx semgrep==1.188.0 --test --config modelsentry/mcp/semgrep tests/semgrep` |
| Semgrep `p/python` (high) | `uvx semgrep==1.188.0 scan --error --severity ERROR --config p/python modelsentry sweep` |
| Dependency audit | `uv export --all-groups --no-emit-project --format requirements-txt > /tmp/req.txt && uv run pip-audit --strict --disable-pip -r /tmp/req.txt` |
| Secrets | `gitleaks git --redact .` |
| Docs | `uv run mkdocs build --strict` |
| Corpus | `uv run modelsentry corpus build --out /tmp/c --force && uv run modelsentry corpus verify --dir /tmp/c` |
| Detection gate | `uv run modelsentry evaluate --dir /tmp/c` (100% in-scope recall, 0 high/critical on benign) |
| Finding pages current | `uv run modelsentry rules docs --out-dir docs/reference/findings && git diff --exit-code docs/reference/findings` |

Doctests in `modelsentry/` run as part of `pytest`.

## Project-specific safety gates

- `tests/test_safety_gates.py` walks the AST of every module in `modelsentry/` and `sweep/` and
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

## Changing the pickle policy

The built-in policy is `modelsentry/models/policies/pickle.yaml` (format in
[Configuration](configuration.md#policy-file)).

The deny list also classifies callables named in Keras configurations.

1. **Deny** an entry when loading it can run code, touch the filesystem or network,
   or load another serialised object. Cite the reason in a YAML comment.
2. **Allow** only plain data types and reconstruction helpers whose behaviour is
   fixed (e.g. `torch._utils._rebuild_tensor_v2`). Never allow a module wildcard for
   a package that contains loaders.
3. Add a test in `tests/test_policy.py` (positive and negative) and, for a new attack
   technique, a corpus sample (below) so `evaluate` measures it.

## Adding a finding rule

1. Add a `Rule` to `modelsentry/rules.py` (ID, title, default severity, summary,
   description, example, remediation, false positives, references) and append it to
   `RULES`. IDs are never reused.
2. Report it from the analyzer through `StreamContext.finding(rule, ...)`.
   `tests/test_rules.py` fails if a catalogued rule is never reported.
3. Regenerate the pages:
   `uv run modelsentry rules docs --out-dir docs/reference/findings`, and add the new
   page to the `Findings` section of `mkdocs.yml` (a test checks this; the
   pre-commit hook and CI check that the pages are current).

## Adding a YARA rule

1. Add the rule to a file in `modelsentry/yara/rules/` (or add a new `.yar` file; every
   file there is loaded and shipped in the wheel). The metadata `description` and
   `severity` (`info` to `critical`) are mandatory. Compiler warnings are errors.
2. Match the **whole construct**, not a word: tokenizer vocabularies contain words such as
   `subprocess`. Bound every repetition (`{0,200}`, never `*`).
3. Add a positive and a negative case to `tests/test_yara.py`. A test fails when a rule
   has no positive or no negative case.
4. Run `evaluate`: a rule of severity high or critical that hits a benign sample fails
   the detection gate.

## Adding a Semgrep rule for MCP servers

1. Add the rule to `modelsentry/mcp/semgrep/mcp-node.yaml` or `mcp-python.yaml`, with
   `metadata.finding` set to a rule ID from `modelsentry/rules.py` and the matching severity
   (`ERROR` for high, `WARNING` for medium).
2. Add matching (`ruleid:`) and harmless (`ok:`) examples to the file of the same name in
   `tests/semgrep/` and run the rule tests from the table above.

## Regenerating the name and template lists

`modelsentry/models/policies/chat_templates.yaml` holds hashes of the chat templates in
llama.cpp. To update it, clone llama.cpp, set `source:` to the new commit and replace the
`templates:` block with the output of:

```bash
uv run python - path/to/llama.cpp/models/templates <<'PY'
import sys
from pathlib import Path
from modelsentry.models.template_library import template_hash

for path in sorted(Path(sys.argv[1]).glob("*.jinja"), key=lambda p: p.name):
    print(f"  {path.stem}: {template_hash(path.read_text())}")
PY
```

Scan the new templates first (`scan_template` must report nothing but `MS-TPL-004`), so
that a hash is never added for a template the analyzer objects to.

`modelsentry/models/policies/keras.yaml` lists class names from the public API of Keras
and tf-keras. Its header names the source files and commits. After a Keras release,
add the new exports of `keras/api/*/__init__.py` and compare `non_modeling_functions` with
`NON_MODELING_APIS` in `keras/src/saving/serialization_lib.py`. A missing class only costs
a medium `MS-KER-003` finding.

## Project layout

```text
modelsentry/            package
  cli.py config.py log.py errors.py
  policy.py changes.py  policy file, scan of a git change (M5)
  findings.py rules.py  finding model and catalogue (M1)
  evaluate.py           corpus scoring (M1)
  corpus/               safe corpus generator (M0)
  models/               model scanner: sniffing, streams, pickle walker, policy (M1);
                        Keras, GGUF, Jinja, ONNX, safetensors analyzers (M2)
    policies/           pickle allow/deny lists, Keras names, known chat templates
  mcp/                  MCP configurations, packages and tool definitions (M3)
  yara/                 YARA engine and built-in rules (M2)
  report/               table, JSON, SARIF, Markdown and CycloneDX reports (M1, M5)
sweep/                  research sweep: collectors, database, analysis notebook (M6)
action/                 GitHub Action: action.yml and its two scripts (M5)
rules/semgrep/          project Semgrep rules + rule tests
corpus/mcp_servers/     small MCP servers to test against, run only in the sandbox
tests/semgrep/          examples for the rules in modelsentry/mcp/semgrep/
tests/                  pytest suite (+ recording unpickler harness)
docs/                   MkDocs site (this documentation)
corpus/generated/       build output (git-ignored)
```
