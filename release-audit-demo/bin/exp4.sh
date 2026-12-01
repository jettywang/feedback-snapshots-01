#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options --allow-unsafe)

echo "########## RUN C: --all-build-deps (sdist+wheel+editable) ##########"
rm -f hook.log rC.txt
time "$PC" "${ARGS[@]}" --all-build-deps -o rC.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "--- rC.txt ---"; cat rC.txt
echo "--- hook log C (order matters) ---"; cat hook.log

echo
echo "########## RUN D: --only-build-deps --all-build-deps (no runtime reqs) ##########"
rm -f hook.log rD.txt
time "$PC" "${ARGS[@]}" --only-build-deps --all-build-deps -o rD.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "--- rD.txt ---"; cat rD.txt
echo "--- hook log D ---"; cat hook.log
