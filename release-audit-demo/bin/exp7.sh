#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)

echo "### staticpkg: cold compile (no existing output) ###"
rm -f hook.log cold.txt
"$PC" "${ARGS[@]}" -o cold.txt "$ROOT/pkgs/static-pkg/pyproject.toml" >/dev/null 2>&1
echo "cold hook log:"; [ -f hook.log ] && cat hook.log || echo "  <none>"

echo
echo "### staticpkg: second compile WITH existing output file (LocalRequirementsRepository) ###"
rm -f hook.log
cp cold.txt warm.txt
"$PC" "${ARGS[@]}" -o warm.txt "$ROOT/pkgs/static-pkg/pyproject.toml" >/dev/null 2>&1
echo "warm hook log:"; [ -f hook.log ] && cat hook.log || echo "  <none>"
echo "outputs identical? $(diff -q cold.txt warm.txt >/dev/null && echo YES || echo NO)"

echo
echo "### demonstrate repository class actually used, via -v debug ###"
"$PC" "${ARGS[@]}" -v -o warm.txt "$ROOT/pkgs/static-pkg/pyproject.toml" 2>&1 | grep -iE "local|repository|existing" | head
