#!/usr/bin/env bash
# Fully offline release-risk demo. No network, no extra projects.
# Builds a local wheelhouse from the packages already installed in the
# active interpreter, then runs every diagnostic scenario.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PC="$REPO/.venv/bin/pip-compile"
PY="$REPO/.venv/bin/python"
SP="$("$PY" -c 'import sysconfig;print(sysconfig.get_paths()["purelib"])')"

ROOT="${TMPDIR:-/tmp}/release-audit"
DEMO="$REPO/release-audit-demo"
rm -rf "$ROOT"; mkdir -p "$ROOT/localindex" "$ROOT/cache" "$ROOT/run"
cp -R "$DEMO/pkgs" "$ROOT/pkgs"

# 1. Offline wheelhouse, rebuilt from installed dist-info (no download)
"$PY" "$DEMO/bin/make_wheels.py" "$SP" "$ROOT/localindex" \
  click packaging setuptools wheel pytest iniconfig pluggy pygments

# Offline switches shared by every compile
export PIP_NO_INDEX=1 PIP_FIND_LINKS="$ROOT/localindex" PIP_DISABLE_PIP_VERSION_CHECK=1
export RECORD_BACKEND_LOG="$ROOT/run/hook.log"

run() { echo; echo "==================== $1 ===================="; shift; "$@"; }

run "E1 static project (expect NO backend process)" "$PC" --no-index \
  --find-links "$ROOT/localindex" --no-build-isolation --cache-dir "$ROOT/cache" \
  --no-header --no-emit-options -o "$ROOT/run/e1.txt" \
  "$ROOT/pkgs/static-pkg/pyproject.toml"
echo "hook log: $([ -f "$ROOT/run/hook.log" ] && cat "$ROOT/run/hook.log" || echo '<no backend spawned>')"

run "E2 dynamic project (backend MUST run)" "$PC" --no-index \
  --find-links "$ROOT/localindex" --no-build-isolation --cache-dir "$ROOT/cache" \
  --no-header --no-emit-options -o "$ROOT/run/e2.txt" \
  "$ROOT/pkgs/dynamic-pkg/pyproject.toml"

run "E3a record backend, plain compile (runtime deps only)" bash -c '
  rm -f "$0"; '"$PC"' --no-index --find-links "'"$ROOT"'/localindex" --no-build-isolation \
    --cache-dir "'"$ROOT"'/cache" --no-header --no-emit-options -o "'"$ROOT"'/run/e3a.txt" \
    "'"$ROOT"'/pkgs/record-pkg/pyproject.toml"; echo "hooks: $(cat "'"$ROOT"'/run/hook.log" 2>/dev/null || echo none)"' \
  "$ROOT/run/hook.log"

run "E3b record backend, --build-deps-for wheel" bash -c '
  rm -f "$0"; '"$PC"' --no-index --find-links "'"$ROOT"'/localindex" --no-build-isolation \
    --cache-dir "'"$ROOT"'/cache" --no-header --no-emit-options --allow-unsafe \
    --build-deps-for wheel -o "'"$ROOT"'/run/e3b.txt" \
    "'"$ROOT"'/pkgs/record-pkg/pyproject.toml"; echo "hooks:"; cat "$0"' \
  "$ROOT/run/hook.log"

run "E4 --all-build-deps (all three hook targets)" bash -c '
  rm -f "$0"; '"$PC"' --no-index --find-links "'"$ROOT"'/localindex" --no-build-isolation \
    --cache-dir "'"$ROOT"'/cache" --no-header --no-emit-options --allow-unsafe \
    --all-build-deps -o "'"$ROOT"'/run/e4.txt" \
    "'"$ROOT"'/pkgs/record-pkg/pyproject.toml"; echo "hooks:"; cat "$0"' \
  "$ROOT/run/hook.log"

run "E5 isolated vs non-isolated (offline wheelhouse)" "$PC" --find-links \
  "$ROOT/localindex" --cache-dir "$ROOT/cache" --no-header --no-emit-options \
  --allow-unsafe --build-isolation --build-deps-for wheel -o "$ROOT/run/e5.txt" \
  "$ROOT/pkgs/buildreq-pkg/pyproject.toml"

echo
echo "All outputs under: $ROOT/run"
