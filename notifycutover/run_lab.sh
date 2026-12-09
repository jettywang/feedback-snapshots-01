#!/usr/bin/env bash
# Reproduce the T20 fixed-time delayed cutover in the batch Linux lab.
# Run from the repository root with the host Python (the lab client is stdlib
# plus the workspace pika source on PYTHONPATH=/work).
set -euo pipefail
cd "$(dirname "$0")/.."
PEERS="${PEERS:-2}"
SECONDS_LIMIT="${SECONDS_LIMIT:-120}"
MODE_ARGS="${MODE_ARGS:---quick}"
exec .venv/bin/python .feedback/lab.py --peers "$PEERS" --seconds "$SECONDS_LIMIT" \
  -- python -m notifycutover.experiment $MODE_ARGS
