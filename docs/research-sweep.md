# Research sweep

The tools in `sweep/` scan a sample of public models and MCP servers and summarise the results
(milestone M6, [ADR 0018](decisions/0018-research-sweep.md)). They are not part of the installed
package: run them in a clone of the repository.

!!! warning "Before you run a sweep"
    A sweep downloads files that strangers published. They are never loaded, and MCP servers start
    only in a sandbox without a network, but a virtual machine is still the better place for it.
    Findings are not verdicts. Check each one by hand, and report a malicious artifact to its
    platform before you publish anything about it.

## Models

```bash
uv sync
export HF_TOKEN=...   # optional, a free read token raises the rate limit
uv run python -m sweep.hf_sweep list --limit 2000 --pool 20000
uv run python -m sweep.hf_sweep scan
```

`list` stores the file names of the models. It downloads nothing.

| Option | Default | Meaning |
|---|---|---|
| `--limit` | required | Models to add to the sample |
| `--sort` | `downloads` | Which models come first: `downloads`, `likes` or `modified` |
| `--pool` | none | Draw the sample at random from so many models instead of taking the first |
| `--seed` | 0 | Changes the random choice |
| `--db` | `sweep/data/sweep.db` | Database |

`scan` downloads files with the suffixes of pickle-based formats (`.bin`, `.ckpt`, `.dill`,
`.joblib`, `.npy`, `.npz`, `.pickle`, `.pkl`, `.pt`, `.pth`) one at a time, scans and deletes them.

| Option | Default | Meaning |
|---|---|---|
| `--limit` | all | Stop after so many models |
| `--max-file-mib` | 500 | Skip larger files |
| `--max-files` | 20 | Files per model, those at the top of the repository first |
| `--db` | `sweep/data/sweep.db` | Database |

Expect roughly 110 GiB of downloads for 2,000 popular models, or 30 GiB with `--max-file-mib 200`
(estimated from [a trial](evaluation.md#trial-of-the-model-sweep)). The Hub limits the volume without a
login, so set `HF_TOKEN` for a large sample.

Files of gated models are not downloaded. Every skipped file is recorded with the reason.

## MCP servers

Needs Docker, two images and Semgrep:

```bash
docker pull "$(uv run python -c 'from sweep.install import NODE_IMAGE; print(NODE_IMAGE)')"
docker pull "$(uv run python -c 'from modelsentry.config import PYTHON_IMAGE; print(PYTHON_IMAGE)')"
export MODELSENTRY_SEMGREP_COMMAND='["uvx","semgrep==1.188.0"]'
uv run python -m sweep.mcp_registry_sweep list --registry-limit 300 --npm-limit 100
uv run python -m sweep.mcp_registry_sweep scan
```

`list` reads the whole official MCP registry (1,043 pages on 2026-12-24, about half a minute) and
npm's search for "mcp-server".

| Option | Default | Meaning |
|---|---|---|
| `--registry-limit` | required | Servers to draw at random from the registry |
| `--npm-limit` | 0 | Packages to draw at random from npm's search |
| `--npm-pool` | 1000 | Search results to draw them from |
| `--packages-only`, `--no-packages-only` | on | Draw only servers that are npm or PyPI packages |
| `--seed` | 0 | Changes the random choice |
| `--db` | `sweep/data/sweep.db` | Database |

`scan` does the following for each package:

1. look it up in its registry and in OSV, as `modelsentry mcp audit --online` does;
2. install it in a container, without running its code;
3. count the install instructions in its README, with and without a version;
4. search its source code, as `modelsentry mcp source` does;
5. start it in the sandbox and check its definitions, as `modelsentry mcp introspect` and
   `mcp check` do.

| Option | Default | Meaning |
|---|---|---|
| `--limit` | all | Stop after so many servers |
| `--docker-option` | none | Option of `docker run` for the installation, for example for a proxy (repeatable) |
| `--db` | `sweep/data/sweep.db` | Database |

A server that does not install or start is a result, not an error. The reason is stored.

## Interrupting and repeating

Stop a scan at any time and start it again: it continues with the next artifact. Exit codes are 0
for success, 1 if some artifacts could not be examined because a service failed (the next run tries
them again) and 2 if the sweep cannot continue.

## Analysis

`sweep/analysis.ipynb` summarises the database:

```bash
uv run --with jupyterlab jupyter lab sweep/analysis.ipynb
```

Set `MODELSENTRY_SWEEP_DB` to use another database. The notebook names no artifact. To look one up,
for example `mcp-9`, take the ninth of its source:

```bash
sqlite3 sweep/data/sweep.db \
  "SELECT name, version FROM targets WHERE source = 'mcp' ORDER BY rowid LIMIT 1 OFFSET 8"
```

Its findings are in the table `findings`. Clear the output of the notebook before you commit it, and
keep the database to yourself.
