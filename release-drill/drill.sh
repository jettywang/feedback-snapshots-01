#!/usr/bin/env bash
# Repeatable local release drill for the setuptools-scm migration.
# Usage: ./drill.sh [all|inspect ...]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${DRILL_PYTHON:-$SCRIPT_DIR/.venv/bin/python}"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi
exec "$PY" "$SCRIPT_DIR/bin/drill.py" "$@"
