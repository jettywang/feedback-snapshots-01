#!/usr/bin/env bash
# Run the full offline drill: self checks + both ordering reviews + comparison.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$HERE/.." && pwd)"

if [ -n "${PYTHON_BIN:-}" ]; then
  PY="$PYTHON_BIN"
elif [ -x "$WORKSPACE_ROOT/.venv/bin/python" ]; then
  PY="$WORKSPACE_ROOT/.venv/bin/python"
else
  PY="$(command -v python3)"
fi

echo "== Using interpreter: $PY"
"$PY" "$HERE/review.py" selftest
echo
"$PY" "$HERE/review.py" drill
