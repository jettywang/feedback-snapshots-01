#!/usr/bin/env bash
# One-command runnable verification for the patch-baseline recovery kit.
#
#   ./patch_recovery/run_drill.sh
#
# Steps:
#   1. Run the focused pytest verification module (identity logic + drill + gate).
#   2. Run the deterministic three-scenario drill and regenerate
#      patch_recovery/output/recovery-report.{json,md} + JSONL journals.
#   3. Run the read-only scanner against the real repository interpreter to
#      prove the three-basis path works outside fixtures.
#
# The drill is fully offline: fixture distributions are materialized under
# $TMPDIR and the recording uninstaller only mutates those fixture trees.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/output"
mkdir -p "${OUTPUT_DIR}"

if [[ -n "${PYTHON:-}" && -x "${PYTHON}" ]]; then
  PY="${PYTHON}"
elif [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
else
  PY="$(command -v python3)"
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export PYTHONDONTWRITEBYTECODE=1

echo "==> Python: ${PY}"
"${PY}" --version

echo
echo "==> [1/3] pytest: tests/unit/test_patch_baseline_recovery.py"
"${PY}" -m pytest -q -o addopts= \
  "${REPO_ROOT}/tests/unit/test_patch_baseline_recovery.py"

echo
echo "==> [2/3] Three-scenario drill (fixed manifest + recording uninstaller)"
"${PY}" -m patch_recovery.drill

echo
echo "==> [3/3] Read-only scan of the real interpreter (.venv) against repo Pipfile.lock"
"${PY}" -m patch_recovery.cli scan \
  --lock "${REPO_ROOT}/Pipfile.lock" \
  --python "${PY}" \
  --approvals "${SCRIPT_DIR}/manifest.json" \
  --format markdown \
  --out "${OUTPUT_DIR}/real-interpreter-scan.md"
echo "    wrote ${OUTPUT_DIR}/real-interpreter-scan.md"

echo
echo "==> Artifacts:"
ls -1 "${OUTPUT_DIR}"
echo
echo "ALL VERIFICATION STEPS PASSED"
