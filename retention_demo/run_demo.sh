#!/usr/bin/env bash
# One-command entry point for the pytest evidence-retention demo.
# Uses the repository .venv when available (it has pytest), otherwise python3.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "$HERE/.." && pwd)"
if [[ -x "$WORKSPACE/.venv/bin/python" ]]; then
  PY="$WORKSPACE/.venv/bin/python"
else
  PY="$(command -v python3)"
fi
export PYTHONPATH="$HERE/src${PYTHONPATH:+:$PYTHONPATH}"
exec "$PY" "$HERE/demo/run_demo.py" "$@"
