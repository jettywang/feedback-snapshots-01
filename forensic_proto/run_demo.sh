#!/usr/bin/env bash
# Re-runnable forensic prototype demo for FB-20261205-WORK-58477.
# Runs from the repository root (the directory containing this script's parent).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PYTHON_BIN="${PYTHON:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  if [[ -x ".venv/bin/python" ]]; then
    PYTHON_BIN=".venv/bin/python"
  else
    PYTHON_BIN="python3"
  fi
fi
export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"

echo "==> Python: ${PYTHON_BIN}"
"${PYTHON_BIN}" -c "import license_expression; print('license-expression:', license_expression.__file__)" || true

echo "==> [1/5] baseline audit (two branches, same exception, bare MIT)"
"${PYTHON_BIN}" -m forensic_proto.cli audit \
  --case forensic_proto/case_data \
  --snapshot baseline \
  --out forensic_proto/out/baseline

echo "==> [2/5] swapped-attribution audit (exception ownership swapped)"
"${PYTHON_BIN}" -m forensic_proto.cli audit \
  --case forensic_proto/case_data \
  --snapshot swapped-attribution \
  --out forensic_proto/out/swapped-attribution

echo "==> [3/5] position-free plain symbol tables (reviewer quick view)"
"${PYTHON_BIN}" -m forensic_proto.cli symbols \
  --case forensic_proto/case_data --snapshot baseline \
  --out forensic_proto/out/baseline
"${PYTHON_BIN}" -m forensic_proto.cli symbols \
  --case forensic_proto/case_data --snapshot swapped-attribution \
  --out forensic_proto/out/swapped-attribution

echo "==> [4/5] independent write->re-read verification of both reports"
"${PYTHON_BIN}" -m forensic_proto.cli verify \
  --case forensic_proto/case_data \
  --report forensic_proto/out/baseline/forensic_report.json
"${PYTHON_BIN}" -m forensic_proto.cli verify \
  --case forensic_proto/case_data \
  --report forensic_proto/out/swapped-attribution/forensic_report.json

echo "==> [5/5] prototype self-tests (pytest)"
"${PYTHON_BIN}" -m pytest -q -o addopts= forensic_proto/test_forensic_proto.py

echo "==> Done. Key artifacts:"
echo "    forensic_proto/out/baseline/forensic_report.md"
echo "    forensic_proto/out/baseline/forensic_report.json"
echo "    forensic_proto/out/swapped-attribution/forensic_report.md"
echo "    forensic_proto/out/swapped-attribution/forensic_report.json"
echo "    forensic_proto/out/baseline/symbols_simple.md"
echo "    forensic_proto/out/swapped-attribution/verification.json"
