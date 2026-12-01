#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"
PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"
cd "$ROOT/run"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)
export PYTHONPATH="$ROOT/instrument"
echo "### COLD (no output file): expect no LocalRequirementsRepository ###"
rm -f out.txt
"$PC" "${ARGS[@]}" -o out.txt "$ROOT/pkgs/static-pkg/pyproject.toml" 2>&1 | grep INSTRUMENT
echo
echo "### WARM (output file exists): expect LocalRequirementsRepository ACTIVATED ###"
"$PC" "${ARGS[@]}" -o out.txt "$ROOT/pkgs/static-pkg/pyproject.toml" 2>&1 | grep INSTRUMENT
