# Installation

## Prerequisites

| Tool | Version checked | Notes |
|---|---|---|
| Python | 3.12 (`>=3.12,<3.13`) | `uv` can install it for you. |
| [uv](https://docs.astral.sh/uv/) | 0.11.x | Manages the virtualenv and the locked dependencies (`uv.lock`). |
| git | any recent | |
| Docker | 29.x | Only for `modelsentry mcp introspect` and `mcp monitor`. Start the Docker service before using it. |

## Install the command

```bash
uv tool install git+https://github.com/pratikjeware/modelsentry
modelsentry --version
```

Expected output:

```text
modelsentry 0.1.0.dev0
```

To try it without installing:
`uvx --from git+https://github.com/pratikjeware/modelsentry modelsentry --help`.

!!! warning "Not on PyPI yet"
    The PyPI package called `modelsentry` is a different project that watches models in production.
    Do not install it for this one. Both use the command and the Python package `modelsentry`, so do not
    put them into the same environment.

`modelsentry mcp source` also needs [Semgrep](https://semgrep.dev/docs/), and `mcp monitor` needs an image
that you build once ([Usage](usage.md#modelsentry-mcp-monitor)).

## Install from a clone

For development, and for the examples that use files of the repository:

```bash
git clone https://github.com/pratikjeware/modelsentry.git
cd modelsentry
uv sync            # creates .venv with locked runtime + dev dependencies
uv run modelsentry --version
```

To install only the runtime dependencies (no dev tools): `uv sync --no-dev`.

## OS-specific notes

### Linux

Wheels exist for every dependency on x86_64 and aarch64 glibc systems; no compiler
is needed; `yara-python` bundles libyara, so YARA itself does not have to be
installed. On Alpine (musl) `h5py` or `yara-python` may need to build from source: install
`hdf5-dev` and a C compiler first or use a glibc-based image.

### macOS

Apple Silicon and Intel are supported. If `uv` is not installed:
`brew install uv` or `curl -LsSf https://astral.sh/uv/install.sh | sh`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `error: No interpreter found for Python >=3.12, <3.13` | `uv python install 3.12` |
| `The lockfile at uv.lock needs to be updated` | You edited `pyproject.toml`; run `uv lock` and commit `uv.lock`. |
| TLS errors behind a corporate proxy | Set `UV_NATIVE_TLS=1` (or `SSL_CERT_FILE`) so uv trusts the system CA store. |
| `h5py` fails to import | Reinstall with `uv sync --reinstall-package h5py`; check you are on a supported platform. |
