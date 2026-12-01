#!/usr/bin/env bash
# Rerunnable entry point for the pipenv sync cross-project attribution diagnostic.
# Usage:
#   diagnostics/ci-sync-trace/run_diagnostic.sh [--orders both|alpha-first|beta-first]
#                                               [--scenarios a,b,c] [--out DIR] [--strict]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RUNS_DIR="$SCRIPT_DIR/runs"
mkdir -p "$RUNS_DIR"

if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PYTHON="$REPO_ROOT/.venv/bin/python"
else
  PYTHON="$(command -v python3)"
fi

echo "[run_diagnostic] repo_root=$REPO_ROOT"
echo "[run_diagnostic] python=$PYTHON"
cd "$SCRIPT_DIR"
export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONUNBUFFERED=1

# Full console output is teed for the on-call record; structured evidence lives
# in the timestamped run directory under runs/.
"$PYTHON" -m ci_sync_diag.cli "$@" 2>&1 | tee "$RUNS_DIR/latest-console.log"
