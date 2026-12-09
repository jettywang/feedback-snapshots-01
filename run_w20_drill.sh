#!/usr/bin/env bash
# SS-261208-W20 one-command acceptance drill wrapper.
# Usage: ./run_w20_drill.sh [extra args passed to `python -m w20_drill run-all`]
set -euo pipefail
cd "$(dirname "$0")"
PY=".venv/bin/python"
if [ ! -x "$PY" ]; then PY="python3"; fi
exec "$PY" -m w20_drill run-all "$@"
