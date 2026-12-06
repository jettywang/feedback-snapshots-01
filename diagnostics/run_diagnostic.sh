#!/usr/bin/env bash
# Stage-by-stage RST image layout diagnostic for readme_renderer.
# Usage: diagnostics/run_diagnostic.sh [--check] [--no-browser]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-$ROOT/.venv/bin/python}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi
cd "$ROOT"
exec "$PYTHON_BIN" diagnostics/image_layout_trace.py "$@"
