#!/usr/bin/env sh
# Reproduce the supplier-JUnit DLP acceptance chain from the repository root.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
PY="$REPO_ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
  PY=python3
fi
exec "$PY" "$SCRIPT_DIR/run_acceptance.py" "$@"
