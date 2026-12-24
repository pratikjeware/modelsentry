# Configuration

Settings are typed (`pydantic-settings`) and read, in order of precedence, from
command-line options, environment variables, then a `.env` file in the working
directory (git-ignored; copy `.env.example`). Every setting has a safe default.
No secrets are needed so far; when they are (for example a Hugging Face token in M6)
they will only be read from the environment.

| Setting (env var) | Type | Default | CLI override | Effect |
|---|---|---|---|---|
| `MODELSENTRY_LOG_LEVEL` | `DEBUG` \| `INFO` \| `WARNING` \| `ERROR` | `INFO` | `--log-level` | Minimum level of emitted log records. Invalid values fail at startup. |
| `MODELSENTRY_LOG_JSON` | bool | `false` | `--log-json/--no-log-json` | Emit one JSON object per log line (`time`, `level`, `logger`, `message`, plus structured fields such as `sample_id`). |
| `MODELSENTRY_CORPUS_DIR` | path | `corpus/generated` | `--out` (build), `--dir` (verify, evaluate) | Where the corpus is written and verified. |
| `MODELSENTRY_PICKLE_POLICY` | path | built-in policy | `--policy` | [Policy file](#policy-file). An invalid file is a configuration error (exit 2). |
| `MODELSENTRY_MAX_STREAM_BYTES` | int > 0 | `4294967296` (4 GiB) | | Bytes read from any one stream, after decompression. Bounds decompression bombs. |
| `MODELSENTRY_MAX_OPCODES` | int > 0 | `10000000` | | Pickle opcodes analysed per stream. |
| `MODELSENTRY_MAX_MEMBERS` | int > 0 | `10000` | | Zip or tar members inspected per archive. |
| `MODELSENTRY_MAX_STREAMS` | int > 0 | `64` | | Back-to-back pickle streams analysed per file (legacy PyTorch files hold several). |
| `MODELSENTRY_MAX_DEPTH` | int > 0 | `4` | | Nesting depth of containers and embedded pickles. |
| `MODELSENTRY_SIGNATURE_WINDOW_BYTES` | int > 0 | `33554432` (32 MiB) | | Leading bytes of each file, archive member or decompressed stream matched against the YARA rules. |
| `MODELSENTRY_PICKLESCAN_COMMAND` | JSON list of strings | `["picklescan"]` | | Command prefix that runs picklescan in `crosscheck`. |
| `MODELSENTRY_MODELSCAN_COMMAND` | JSON list of strings | `["modelscan"]` | | Command prefix that runs modelscan in `crosscheck`. |
| `MODELSENTRY_FICKLING_COMMAND` | JSON list of strings | `["fickling"]` | | Command prefix that runs fickling in `crosscheck`. |
| `MODELSENTRY_CROSSCHECK_TIMEOUT` | float > 0 | `120` | | Seconds each external tool may run per file. |
| `MODELSENTRY_SEMGREP_COMMAND` | JSON list | `["semgrep"]` | | Command that starts Semgrep for `mcp source`. |
| `MODELSENTRY_SEMGREP_TIMEOUT` | float > 0 | `600` | | Seconds Semgrep may run per directory. |
| `MODELSENTRY_SANDBOX_IMAGE` | string | `python:3.12-slim`, pinned by digest | `--image` | Docker image of `mcp introspect`. |
| `MODELSENTRY_INTROSPECT_TIMEOUT` | float > 0 | `60` | | Seconds a server has to answer all questions. |
| `MODELSENTRY_MONITOR_IMAGE` | string | `modelsentry-sandbox` | | Docker image of `mcp monitor`. It needs `strace` and the server's runtime. |
| `MODELSENTRY_MONITOR_TIMEOUT` | float > 0 | `300` | | Seconds for each of the two runs of `mcp monitor`. |
| `MODELSENTRY_TOOL_TIMEOUT` | float > 0 | `10` | | Seconds `mcp monitor` waits for the answer of one tool. |
| `MODELSENTRY_PIN_STORE` | path | `~/.modelsentry/pins.db` | | SQLite database of `mcp pin` and `mcp verify`. |

Reaching any `MAX_*` limit stops the analysis of that stream or archive and reports
`MS-SCAN-001` at **high** severity, so a file can never pass a scan by being too big
or too deeply nested. The signature window is different: YARA is a second opinion, the
analyzers still read the whole stream, so data beyond the window is not a finding
([ADR 0007](decisions/0007-yara-signatures.md)).

Example `.env`:

```dotenv
MODELSENTRY_LOG_LEVEL=DEBUG
MODELSENTRY_LOG_JSON=true
MODELSENTRY_PICKLESCAN_COMMAND='["uvx","picklescan==1.0.5"]'
```

## Policy file

One YAML file for the decisions of a project, passed with `--policy`. Every key except
`version` is optional.

```yaml
version: 1
fail_on: medium           # severity that fails a check; default high
trusted_publishers:
  npm: ["@acme"]          # npm scopes whose publisher you know
allow:
  - module: mylib.models  # your own classes
    names: "*"            # every name in exactly this module (not submodules)
  - module: sklearn.linear_model._base
    names: [LinearRegression]
deny:
  - module: acme.legacy   # module name as pickle spells it
    names: "*"            # every name in the module and in its submodules
    severity: high        # medium, high or critical; default critical
```

| Key | Effect |
|---|---|
| `fail_on` | Used by every command with `--fail-on`; the option wins. |
| `trusted_publishers.npm` | `MCP-PKG-002` (similar name) and `MCP-PKG-006` (new package) are not reported for packages of these scopes. All other checks stay. PyPI has no scopes, and a model file does not say who published it. |
| `allow`, `deny` | Imports in pickles. They **add** to the [built-in lists](https://github.com/pratikjeware/modelsentry/blob/main/modelsentry/models/policies/pickle.yaml). |
| `replace_built_in` | `true` uses only your lists. Everything you do not deny is then at most a medium finding. |

### How imports are classified

How an import `module.name` is classified (ADR 0004):

1. It is checked under every spelling pickle could resolve it to: the Python 2
   alias (`__builtin__` is `builtins`) and, for dotted names such as
   `os.path.join`, every intermediate attribute.
2. If any spelling matches `deny`, the result is `MS-PKL-001` at the entry's
   severity. **Deny always wins over allow**, so you cannot allow what the built-in list
   denies without `replace_built_in`.
3. Otherwise, if it matches `allow`, it is silent.
4. Otherwise it is `MS-PKL-002` (medium): unknown code that runs on load.

The file is read with `yaml.safe_load`, capped at 1 MiB and validated strictly
(unknown keys, wrong types and bad severities are errors).

The deny list is also used for callables named in Keras configurations
(`MS-KER-002`).

## Fixed limits

These bounds protect against hostile input and are not configurable. The scanner
reports reaching one of its own as a finding.

| Limit | Value | Where |
|---|---|---|
| Maximum `labels.csv` size | 1 MiB | `modelsentry.corpus.build.MAX_LABELS_BYTES` |
| Maximum artifact size | 16 MiB | `modelsentry.corpus.build.MAX_ARTIFACT_BYTES` |
| Minimum artifacts per label (default) | 40 | `modelsentry.corpus.build.MIN_PER_LABEL` |
| Pickle policy file | 1 MiB | `modelsentry.models.policy.MAX_POLICY_BYTES` |
| Keras configuration | 64 MiB | `modelsentry.models.keras_scan.MAX_CONFIG_BYTES` |
| HDF5 member compressed inside a `.keras` zip | 256 MiB | `modelsentry/models/scanner.py` |
| Safetensors header | 100 MB (the reference implementation's limit) | `modelsentry.models.sniff.SAFETENSORS_MAX_HEADER` |
| Chat template | 1 MiB | `modelsentry.models.jinja_scan.MAX_TEMPLATE_BYTES` |
| ONNX message nesting | 100 | `modelsentry/models/onnx_scan.py` |
| MCP client configuration | 16 MiB (a larger file is an error, exit 2) | `modelsentry.mcp.config_parse.MAX_CONFIG_BYTES` |
| Captured MCP definitions | 16 MiB (a larger file is an error, exit 2) | `modelsentry.mcp.definitions.MAX_CAPTURE_BYTES` |
| Answer of a package registry | 64 MiB (a larger one is an error, exit 1) | `modelsentry.mcp.registry.MAX_RESPONSE_BYTES` |
| Output of a server in `mcp introspect` | 16 MiB (more is an error, exit 2) | `modelsentry.mcp.definitions.MAX_CAPTURE_BYTES` |
| System calls recorded by `mcp monitor`, per run | 128 MiB (more is an error, exit 1) | `modelsentry.mcp.introspect.MAX_TRACE_BYTES` |
| Source file searched by `mcp source` | 5 MB (a larger file is a finding) | `modelsentry.mcp.static_source.MAX_FILE_BYTES` |
| Wait for each step of a registry request | 20 s (then an error, exit 1) | `modelsentry.mcp.registry.TIMEOUT_SECONDS` |
| Model card read for the licence in `bom` | 1 MiB (the rest is ignored) | `modelsentry.models.provenance.MAX_CARD_BYTES` |
| Annotations of a pull request | 10 (GitHub shows no more per step) | `modelsentry.report.annotations.MAX_ANNOTATIONS` |
| Findings listed in a Markdown report | 500 (the number of omitted ones is stated) | `modelsentry.report.markdown.MAX_ROWS` |
| YARA matching time per stream | 30 s | `modelsentry/yara/engine.py` |
