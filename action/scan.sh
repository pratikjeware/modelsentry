#!/usr/bin/env bash
# Run `modelsentry scan-changes` in the checked-out repository.
#
# Findings do not fail this step, so that the report can be uploaded first; the output
# exit-code carries the result to the last step. A check that could not run fails here.
set -euo pipefail

base="${INPUT_BASE:-}"
if [ -z "$base" ]; then
  base="$("$ACTION_PATH/base.sh")"
fi
sarif="$WORK/modelsentry.sarif"
annotations="$WORK/annotations.txt"
rm -f "$sarif" "$annotations"

options=()
if [ -n "${INPUT_POLICY:-}" ]; then
  options+=(--policy "$INPUT_POLICY")
fi
command=(scan-changes --sarif "$sarif" --summary "$GITHUB_STEP_SUMMARY" --annotations "$annotations")
if [ -n "${INPUT_FAIL_ON:-}" ]; then
  command+=(--fail-on "$INPUT_FAIL_ON")
fi

# The output quotes file names and contents. Without this, a line in it could be a command to
# the runner.
token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
echo "::stop-commands::$token"
status=0
"$WORK/venv/bin/modelsentry" ${options[@]+"${options[@]}"} "${command[@]}" -- "$base" || status=$?
echo "::$token::"

if [ "$status" -gt 1 ] || [ ! -f "$sarif" ]; then
  echo "::error title=ModelSentry::The check could not run (exit code $status), see the log."
  exit 2
fi
# Commands to the runner, with everything quoted from files escaped.
cat "$annotations"
{
  echo "sarif-file=$sarif"
  echo "exit-code=$status"
} >>"$GITHUB_OUTPUT"
