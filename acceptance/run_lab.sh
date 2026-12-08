#!/usr/bin/env bash
# Canonical acceptance window: two independent PostgreSQL backends (old/new)
# plus three concurrent writer containers, driven through the feedback lab.
#
# Run from the repository root on the host (the same directory that contains
# .feedback/lab.py).  Requires the local feedback lab fixture to be running
# (it services .lab/*.request and provisions postgres:17-alpine sides).
set -euo pipefail

PEERS="${PEERS:-3}"
SECONDS_LIMIT="${SECONDS_LIMIT:-240}"
LOG="${LOG:-acceptance/LAST_RUN.log}"

cd "$(dirname "$0")/.."

echo ">> lab acceptance: peers=${PEERS} seconds=${SECONDS_LIMIT} log=${LOG}"
python3 .feedback/lab.py --peers "${PEERS}" --seconds "${SECONDS_LIMIT}" \
  -- python3 acceptance/run_acceptance.py 2>&1 | tee "${LOG}"
