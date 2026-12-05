# Configuration

Settings are typed (`pydantic-settings`) and read, in order of precedence, from
command-line options, environment variables, then a `.env` file in the working
directory (git-ignored; copy `.env.example`). Every setting has a safe default.
No secrets are needed in M0; when they are (for example a Hugging Face token in M6)
they will only be read from the environment.

| Setting (env var) | Type | Default | CLI override | Effect |
|---|---|---|---|---|
| `MODELSENTRY_LOG_LEVEL` | `DEBUG` \| `INFO` \| `WARNING` \| `ERROR` | `INFO` | `--log-level` | Minimum level of emitted log records. Invalid values fail at startup. |
| `MODELSENTRY_LOG_JSON` | bool | `false` | `--log-json/--no-log-json` | Emit one JSON object per log line (`time`, `level`, `logger`, `message`, plus structured fields such as `sample_id`). |
| `MODELSENTRY_CORPUS_DIR` | path | `corpus/generated` | `--out` (build), `--dir` (verify) | Where the corpus is written and verified. |

Example `.env`:

```dotenv
MODELSENTRY_LOG_LEVEL=DEBUG
MODELSENTRY_LOG_JSON=true
```

## Fixed limits

These bounds protect `corpus verify` against hostile input and are not configurable:

| Limit | Value | Where |
|---|---|---|
| Maximum `labels.csv` size | 1 MiB | `modelsentry.corpus.build.MAX_LABELS_BYTES` |
| Maximum artifact size | 16 MiB | `modelsentry.corpus.build.MAX_ARTIFACT_BYTES` |
| Minimum artifacts per label (default) | 40 | `modelsentry.corpus.build.MIN_PER_LABEL` |
