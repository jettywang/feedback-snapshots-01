#!/usr/bin/env bash
set -u
ROOT="$TMPDIR/audit"; PC="/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58280/workspace/.venv/bin/pip-compile"; cd "$ROOT/run"
ARGS=(--no-index --find-links "$ROOT/localindex" --no-build-isolation
      --cache-dir "$ROOT/cache" --no-header --no-emit-options)
echo "### static extra 'dev' WITHOUT --extra (marker filters it out) ###"
"$PC" "${ARGS[@]}" -o x0.txt "$ROOT/pkgs/static-pkg/pyproject.toml" 2>/dev/null
grep -c pytest x0.txt | sed 's/^/pytest lines: /'
echo "### WITH --extra dev ###"
"$PC" "${ARGS[@]}" --extra dev -o x1.txt "$ROOT/pkgs/static-pkg/pyproject.toml" 2>/dev/null
grep -E "pytest|extra ==" x1.txt
