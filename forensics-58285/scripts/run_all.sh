#!/usr/bin/env bash
# Reproduce the full task-58285 forensic package end to end, offline.
#   1. build the pair of time-distinct local materials + mint the old lock (R0)
#   2. run the replay / unconfirmable / current-compile matrix (R1..R3b)
#   3. cross-check hashes, cache edges and evidence integrity
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WS_ROOT="$(cd "$PKG_ROOT/.." && pwd)"
PY="${PYTHON:-$WS_ROOT/.venv/bin/python}"
[ -x "$PY" ] || PY="$(command -v python3)"
PC="${FORENSIC_PIP_COMPILE:-$WS_ROOT/.venv/bin/pip-compile}"
[ -x "$PC" ] || PC="$(command -v pip-compile)"
# PIP_COMPILE is a pip boolean config (--compile); never pass a binary path in it.
unset PIP_COMPILE
export FORENSIC_PIP_COMPILE="$PC"
echo "[run_all] python=$PY"
echo "[run_all] pip-compile=$PC"
"$PY" "$PKG_ROOT/scripts/prepare.py" || exit 1
"$PY" "$PKG_ROOT/scripts/run_matrix.py" || { echo "[run_all] matrix reported unexpected exit codes"; }
"$PY" "$PKG_ROOT/scripts/verify.py" || exit 1
echo "[run_all] complete. See $PKG_ROOT/REPORT.md and $PKG_ROOT/analysis/reconciliation.md"
