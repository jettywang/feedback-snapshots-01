#!/usr/bin/env bash
# Reproduce the XML-RPC hardening replay evidence end to end.
# Uses the repository virtualenv if present, otherwise the active python.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
echo "Using Python: $PY"
"$PY" "$SCRIPT_DIR/run_replay.py"
"$PY" "$SCRIPT_DIR/attack_replay.py"
echo "All replay evidence regenerated under $SCRIPT_DIR/evidence/"
