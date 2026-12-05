# 0003: Synthetic benign corpus for M0

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The plan's M0 task says the benign corpus is "downloaded small legitimate models
(tiny BERT, tiny GPT-2, small GGUF) via `huggingface_hub`". AGENTS.md A.1 requires
verifying sources and pinning what we depend on. During M0 the build environment had
no access to `huggingface.co`, so specific repositories, revisions and file hashes
could not be verified, and inventing them is not allowed.

## Decision

- M0's benign set (51 artifacts) is **synthetic**: produced by the same generator,
  covering every format with realistic shapes (allowlisted-only PyTorch state dicts,
  joblib-compressed plain data, numeric `.npy`, Dense-only Keras models, common chat
  templates including a legitimate `namespace()` loop, well-formed safetensors).
- The README M0 task is updated to say so, and fetching real Hugging Face benign
  models (pinned by repo, revision and SHA-256, downloaded to a size-capped directory,
  never loaded) moves to a tracked follow-up before M1's false-positive evaluation.

## Consequences

- The M0 acceptance criterion (>= 40 benign with `labels.csv`) is met and fully
  reproducible offline, including in CI.
- Synthetic benign data under-represents real-world variety (custom classes, NumPy
  reconstruct globals in real checkpoints). M1 must add the real set before claiming
  a 0% false-positive rate on "legitimate models".
