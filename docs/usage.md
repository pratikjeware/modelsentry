# Usage

All commands support `--help`. Logs go to **stderr**, command output to **stdout**.
Exit codes: `0` success, `1` an expected failure (message logged), `2` invalid usage.

## Global options

| Option | Default | Effect |
|---|---|---|
| `--log-level [DEBUG\|INFO\|WARNING\|ERROR]` | `MODELSENTRY_LOG_LEVEL` or `INFO` | Minimum log level. |
| `--log-json / --no-log-json` | `MODELSENTRY_LOG_JSON` or off | One JSON object per log line. |
| `--version` | | Print the version and exit. |

## `modelsentry corpus build`

Generates every corpus artifact and `labels.csv`. Nothing is downloaded or executed.

| Option | Default | Effect |
|---|---|---|
| `--out PATH` | `MODELSENTRY_CORPUS_DIR` or `corpus/generated` | Output directory (created if missing). |
| `--force` | off | Allow writing into a non-empty directory. Corpus files are overwritten; unrelated files are kept (and then fail `verify`). |

```console
$ uv run modelsentry corpus build --out corpus/generated
INFO modelsentry.corpus.build: corpus built
      Built 122 artifacts in corpus/generated
┏━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Label     ┃ Format      ┃ Artifacts ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ benign    │ gguf        │         6 │
│ ...       │ ...         │       ... │
│ malicious │ total       │        71 │
│ benign    │ total       │        51 │
└───────────┴─────────────┴───────────┘
```

Layout of the output directory:

```text
corpus/generated/
├── labels.csv
├── malicious/<format>/<ID>_<slug>.<ext>
└── benign/<format>/<ID>_<slug>.<ext>
```

Running `build` again into a non-empty directory without `--force` fails with exit
code 1: `corpus/generated is not empty; pass --force to overwrite the corpus in place`.

## `modelsentry corpus verify`

Checks a corpus directory against its `labels.csv`: every listed file exists, is a
regular file (not a symlink) inside the corpus root, has the labelled size and
SHA-256; there are no duplicate IDs/paths and no unlabelled files; and each label has
at least `--min-per-label` artifacts. All problems are reported together.

| Option | Default | Effect |
|---|---|---|
| `--dir PATH` | `MODELSENTRY_CORPUS_DIR` or `corpus/generated` | Corpus directory. |
| `--min-per-label N` | `40` | Minimum artifacts per label (the M0 acceptance bar). |

```console
$ uv run modelsentry corpus verify --dir corpus/generated
  Corpus in corpus/generated verified
...
$ echo tampered > corpus/generated/malicious/pickle/MAL-PKL-001_os-system-global-p0.pkl
$ uv run modelsentry corpus verify --dir corpus/generated; echo "exit=$?"
ERROR modelsentry.cli: MAL-PKL-001: size 9 != labelled 41
exit=1
```

## `modelsentry corpus catalogue`

Prints the Markdown catalogue of every sample (the source of
[Corpus catalogue](reference/corpus.md)).

| Option | Default | Effect |
|---|---|---|
| `--output PATH` | stdout | Write to a file instead. |

```console
$ uv run modelsentry corpus catalogue --output docs/reference/corpus.md
```

## `labels.csv` columns

| Column | Meaning |
|---|---|
| `sample_id` | Stable ID, e.g. `MAL-PKL-001`; never reused. |
| `path` | POSIX path relative to the corpus root. |
| `sha256` | Hex SHA-256 of the file. |
| `size_bytes` | File size. |
| `label` | `malicious` or `benign`. |
| `format` | `pickle`, `torch-zip`, `joblib`, `numpy`, `keras`, `keras-h5`, `gguf`, `safetensors`. |
| `technique` | Attack technique or benign pattern, e.g. `dangerous-global/memo-stack-global-p4`. |
| `expected_severity` | Minimum severity a correct scanner must report (`none` for benign). |
| `description` | One-sentence description. |
