#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
# offline: point pip at local wheelhouse AND its cache so isolated env install needs no network
ARGS=(--no-index --find-links "$ROOT/localindex"
      --cache-dir "$ROOT/cache" --no-header --no-emit-options --allow-unsafe
      --pip-args "--find-links $ROOT/localindex")

echo "########## ISOLATION DIMENSION on buildreqpkg (forces backend via build deps) ##########"
echo "### RUN G: --no-build-isolation (reuse current env) ###"
rm -f hook.log g.txt
time "$PC" "${ARGS[@]}" --no-build-isolation --build-deps-for wheel -o g.txt \
  "$ROOT/pkgs/buildreq-pkg/pyproject.toml" 2>&1 | grep -vi "strip-extras" | tail -6
echo "result:"; grep -E "packaging|setuptools|wheel" g.txt

echo
echo "### RUN H: --build-isolation (create fresh env, install build-system.requires) ###"
rm -f hook.log h.txt
time "$PC" "${ARGS[@]}" --build-isolation --build-deps-for wheel -o h.txt \
  "$ROOT/pkgs/buildreq-pkg/pyproject.toml" 2>&1 | tail -8
echo "exit=$?"; [ -f h.txt ] && { echo "result:"; grep -E "packaging|setuptools|wheel" h.txt; } || echo "(no output produced)"
