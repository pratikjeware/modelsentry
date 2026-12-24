# Installation

## Prerequisites

| Tool | Version checked | Notes |
|---|---|---|
| Python | 3.12 (`>=3.12,<3.13`) | `uv` can install it for you. |
| [uv](https://docs.astral.sh/uv/) | 0.11.x | Manages the virtualenv and the locked dependencies (`uv.lock`). |
| git | any recent | |
| Docker | 29.x | Only for `modelsentry mcp introspect` and `mcp monitor`. Start the Docker service before using it. |

## Install from source

```bash
git clone https://github.com/pratikjeware/modelsentry.git
cd modelsentry
uv sync            # creates .venv with locked runtime + dev dependencies
uv run modelsentry --version
```

Expected output:

```text
modelsentry 0.1.0.dev0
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
