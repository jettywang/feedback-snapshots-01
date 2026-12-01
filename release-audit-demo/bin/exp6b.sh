#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
# Inner isolated pip reads these; force offline + local wheelhouse
export PIP_NO_INDEX=1
export PIP_FIND_LINKS="$ROOT/localindex"
export PIP_DISABLE_PIP_VERSION_CHECK=1
ARGS=(--find-links "$ROOT/localindex" --cache-dir "$ROOT/cache"
      --no-header --no-emit-options --allow-unsafe)

echo "### RUN H2: --build-isolation, fully offline via local wheelhouse ###"
rm -f h2.txt
time "$PC" "${ARGS[@]}" --build-isolation --build-deps-for wheel -o h2.txt \
  "$ROOT/pkgs/buildreq-pkg/pyproject.toml" 2>&1 | tail -4
echo "exit=${PIPESTATUS[0]}"
[ -f h2.txt ] && { echo "--- h2.txt ---"; cat h2.txt; } || echo "(no output)"
