#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)
rm -f hook.log d1.txt
echo "### dynamicpkg: dependencies are dynamic -> static parse returns None"
"$PC" "${ARGS[@]}" -o d1.txt "$ROOT/pkgs/dynamic-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "=== output d1.txt ==="; cat d1.txt
