# Releasing

For maintainers. Publishing a GitHub release uploads the package to PyPI and the documentation to
GitHub Pages ([ADR 0019](decisions/0019-release-1-0.md)). Nothing else publishes.

## Once, before the first release

| Where | Setting |
|---|---|
| [PyPI, Publishing](https://pypi.org/manage/account/publishing/) | Add a pending publisher for GitHub: owner `pratikjeware`, repository `modelsentry`, workflow `release.yml`, environment `pypi`. The project name is `modelsentry-scanner`. This does not reserve the name. |
| GitHub, Settings > Environments | Create `pypi` with yourself as required reviewer, so that every upload waits for your approval. |
| GitHub, Settings > Pages | Source: GitHub Actions. |
| GitHub, Settings > Environments > `github-pages` | Allow deployments from tags that match `v*`. |
| GitHub, Settings > Advanced Security | Turn on private vulnerability reporting. `SECURITY.md` sends people there. |
| GitHub, Settings > Rules | Protect `main`: pull requests with passing checks only. |

## Every release

1. In a pull request, set the version with `uv version 1.2.3`, rename `Unreleased` in
   `CHANGELOG.md` to the version and date, and add a new empty `Unreleased`.
2. Merge it and wait until CI has passed on `main`.
3. Draft a [new release](https://github.com/pratikjeware/modelsentry/releases/new) with the tag
   `v1.2.3` on `main`. Copy the section of the changelog into it.
4. For the Marketplace, tick "Publish this Action to the GitHub Marketplace". The first time, GitHub asks
   you to accept an agreement, and it needs two-factor authentication.
5. Publish the release, and approve the job "Publish to PyPI".
6. Install the new version on another machine and scan a file with it.

## If something goes wrong

| Problem | What to do |
|---|---|
| "Build and check the package" fails | Nothing was uploaded. Delete the release and the tag, fix the cause and start again. |
| The upload fails with `invalid-publisher` | The publisher on PyPI does not match the table above. Correct it and run the job again. |
| `Tag is not allowed to deploy to github-pages` | Allow tags `v*` in that environment, or start the workflow "Documentation" by hand on `main`. |
| The published version is broken | [Yank](https://docs.pypi.org/project-management/yanking/) it on PyPI and release a new version. A version number cannot be used twice. |
