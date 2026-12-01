#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)

echo "########## RUN A: plain compile (runtime deps only) ##########"
rm -f hook.log rA.txt
time "$PC" "${ARGS[@]}" -o rA.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "--- rA.txt ---"; cat rA.txt
echo "--- hook log A ---"; cat hook.log

echo
echo "########## RUN B: --build-deps-for wheel ##########"
rm -f hook.log rB.txt
time "$PC" "${ARGS[@]}" --build-deps-for wheel -o rB.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "--- rB.txt ---"; cat rB.txt
echo "--- hook log B ---"; cat hook.log
