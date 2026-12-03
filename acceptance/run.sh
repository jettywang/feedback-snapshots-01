#!/usr/bin/env bash
# Reproduce the two-matrix acceptance for FB-20261204-WORK-58401.
# Usage: acceptance/run.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PYTHON="${ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON}" ]]; then
  PYTHON="$(command -v python3)"
fi

exec "${PYTHON}" "${SCRIPT_DIR}/run_acceptance.py" "$@"
