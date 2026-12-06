#!/usr/bin/env bash
# Create the drill driver venv and install the probe/orchestrator dependencies.
# On a machine with PyPI access this is the only setup needed before ./drill.sh.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
python3 -m venv "$ROOT/.venv"
"$ROOT/.venv/bin/python" -m pip install --upgrade pip
"$ROOT/.venv/bin/pip" install -r "$ROOT/requirements-drill.txt"
echo "drill venv ready: $ROOT/.venv (run ./drill.sh all)"
