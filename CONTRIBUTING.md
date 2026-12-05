# Contributing to ModelSentry

Thanks for helping. ModelSentry is a security tool, so the bar is high and the rules
are strict; please read [AGENTS.md](AGENTS.md) (it applies to humans too) and the
plan in [README.md](README.md) before starting.

## Workflow

1. Open or pick an issue and agree on the approach for anything non-trivial.
2. Branch from `main`; keep one logical change per pull request (ideally < 400 lines).
3. Write tests first or alongside, including a negative or edge case.
4. Run every quality gate locally (see [docs/development.md](docs/development.md)).
   `uv run pre-commit install --hook-type pre-commit --hook-type pre-push` runs most
   of them automatically.
5. Update docs, the corpus catalogue (if samples changed), `CHANGELOG.md` and add an
   ADR in `docs/decisions/` for any design decision.
6. Open a PR with a [Conventional Commits](https://www.conventionalcommits.org/) title
   (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`) and restate the
   acceptance criteria it meets.

## Hard rules

- Never load, unpickle, render or execute scanned artifacts outside the sandbox.
- Never commit real malware, credentials or non-localhost exfiltration endpoints;
  corpus payloads must come from `modelsentry/corpus/payloads.py`.
- No suppressions (`# noqa`, `# type: ignore`, `# nosec`, skips, xfails) without a
  one-line justification and a linked issue.
- No TODO/FIXME/stub code on `main`.

## Reporting security issues

Do not open a public issue; follow [SECURITY.md](SECURITY.md).

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
