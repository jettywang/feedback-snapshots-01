#!/usr/bin/env bash
# Run the two-site WAL receipt fault drill.
# Usage: field_wal/run_drill.sh [workdir]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"
if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PY="$ROOT_DIR/.venv/bin/python"
else
  PY="$(command -v python3)"
fi
WORKDIR="${1:-field_drill_work}"
exec "$PY" -m field_wal.drill run --workdir "$WORKDIR"
