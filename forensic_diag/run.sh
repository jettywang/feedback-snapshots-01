#!/usr/bin/env bash
# Minimal reproducible entry point for the forensic table-extraction diag.
# Run from the repository root (the workspace containing .venv/).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=".venv/bin/python"
[ -x "$PY" ] || PY="python3"
"$PY" forensic_diag/make_fixture.py
"$PY" forensic_diag/diagnose.py
"$PY" -m pytest forensic_diag/test_diagnostic.py -o addopts='' -q
echo "OK: report at forensic_diag/out/诊断报告.md"
