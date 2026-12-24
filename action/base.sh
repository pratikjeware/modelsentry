#!/usr/bin/env bash
# Print the commit or tree that the working tree is compared with.
#
# Pull requests: the first parent of the merge commit GitHub creates, which is the target
# branch. Other events: the empty tree, so that every file of the repository is checked.
# Reads GITHUB_EVENT_NAME, GITHUB_BASE_REF and GITHUB_SHA. Anything unclear is an error,
# because comparing with the wrong commit would hide files.
set -euo pipefail

fail() {
  echo "::error title=ModelSentry::$1" >&2
  exit 2
}

if [ "${GITHUB_EVENT_NAME:-}" = "pull_request_target" ]; then
  fail "Use the pull_request event. With pull_request_target the change is not checked out."
fi
if [ -z "${GITHUB_BASE_REF:-}" ]; then
  git hash-object -t tree /dev/null
  exit 0
fi
if [ "$(git rev-parse HEAD)" != "${GITHUB_SHA:-}" ]; then
  fail "Check out the merge commit (do not set ref in actions/checkout), or set the input base."
fi
if ! git rev-parse --quiet --verify 'HEAD^2^{commit}' >/dev/null; then
  fail "Set fetch-depth: 2 in actions/checkout, so that the target branch is available."
fi
git rev-parse 'HEAD^1'
