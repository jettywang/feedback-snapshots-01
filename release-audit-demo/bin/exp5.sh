#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex"
      --cache-dir "$ROOT/cache" --no-header --no-emit-options --allow-unsafe)

echo "########## SAME PACKAGE (recordpkg), TWO RUNS, IDENTICAL OUTPUT EXPECTED ##########"
echo "### RUN E: default (static parse path, --no-build-isolation) ###"
rm -f hook.log rE.txt
time "$PC" "${ARGS[@]}" --no-build-isolation -o rE.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "hook log E:"; [ -f hook.log ] && cat hook.log || echo "  <no backend spawned>"

echo
echo "### RUN F: --build-deps-for wheel forces backend (still --no-build-isolation) ###"
rm -f hook.log rF.txt
time "$PC" "${ARGS[@]}" --no-build-isolation --build-deps-for wheel -o rF.txt "$ROOT/pkgs/record-pkg/pyproject.toml" 2>&1 | grep -v strip-extras
echo "hook log F:"; cat hook.log

echo
echo "### Runtime pin lines identical? (compare click line only) ###"
grep click rE.txt > e.pin; grep click rF.txt > f.pin
if diff -q e.pin f.pin >/dev/null; then echo "IDENTICAL runtime output:"; cat e.pin; else echo "DIFFER:"; diff e.pin f.pin; fi
