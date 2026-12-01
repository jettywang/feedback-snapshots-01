#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)
rm -f hook.log s1.txt
"$PC" "${ARGS[@]}" -o s1.txt "$ROOT/pkgs/static-pkg/pyproject.toml"
echo "=== output s1.txt ==="; cat s1.txt
echo "=== backend hook log ==="; [ -f hook.log ] && cat hook.log || echo "NO BACKEND PROCESS SPAWNED (static parse only)"
