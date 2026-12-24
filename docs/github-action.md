# GitHub Action

The action checks the model files and MCP configurations that a pull request changes. It fails
if a finding reaches the configured severity, lists the findings in the job summary and sends
them to [code scanning](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts).
No model is loaded and no MCP server is started.

## Set it up

```yaml
# .github/workflows/modelsentry.yml
name: ModelSentry
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # for code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2   # the pull request and the branch it goes to
          lfs: true        # models are often stored in Git LFS
      - uses: pratikjeware/modelsentry@v1.0.0
```

A tag can be moved. Replace `v1.0.0` with the full hash of its commit, so that the action cannot change
unnoticed. Before version 1.0.0 the path was `pratikjeware/modelsentry/action`. The action runs on Linux and macOS.

To block the merge, make the job a required check in the rules of the branch. Code scanning is
free for public repositories; in others, set `upload-sarif: false` if you do not have it.

## Inputs and output

| Input | Default | Effect |
|---|---|---|
| `fail-on` | `fail_on` of the policy, or `high` | Severity that fails the job. |
| `policy` | built-in policy | Path of a [policy file](configuration.md#policy-file) in the repository. |
| `base` | see below | Commit to compare with. |
| `upload-sarif` | `true` | Send the findings to code scanning. |

The output `sarif-file` is the path of the report on the runner.

## What is checked

| Event | Files |
|---|---|
| `pull_request` | Those that differ from the target branch |
| `push`, `schedule` and others | All files in the repository |
| `pull_request_target` | An error, because this event does not check out the change |

How files are recognised is described under
[`scan-changes`](usage.md#modelsentry-scan-changes).

## Where findings appear

| Place | Content |
|---|---|
| Annotations of the pull request | The ten worst findings, at the file they concern |
| Job summary | All findings as a table (at most 500) |
| Code scanning ("Security" tab) | All findings |

GitHub's own check "Code scanning results" says "No new alerts in code changed by this pull
request" for model files, even if it received findings. It only counts alerts on lines of the
diff, and binary files have none. Make the job of the action the required check, not that one.

## Keep the check trustworthy

A pull request can also change the workflow and the policy file. Require a review of
`.github/` and the policy file, for example with a `CODEOWNERS` file.

## Troubleshooting

| Message | Fix |
|---|---|
| `Set fetch-depth: 2 in actions/checkout` | Add it as in the example. |
| `Check out the merge commit` | Remove `ref` from `actions/checkout`, or set the input `base`. |
| `Git LFS pointer: the file itself was not downloaded` | Add `lfs: true` to `actions/checkout`. |
| `submodule is not checked out` | Add `submodules: true` to `actions/checkout`. |
| The upload fails with `Resource not accessible by integration` | Add the permission `security-events: write`. |
