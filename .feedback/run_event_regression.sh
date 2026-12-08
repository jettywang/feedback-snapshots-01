#!/usr/bin/env bash
# Run the live event pause/resume regression inside the Linux lab fixture.
#
#   python3 .feedback/lab.py --seconds 240 -- bash .feedback/run_event_regression.sh
#
# Requires LAB_OLD_HOST/LAB_OLD_PORT and LAB_PASSWORD for the broker.
set -euo pipefail

cd "$(dirname "$0")/.."

# The fixture's broker is Redis authenticated with a password only; LAB_USER
# names the PostgreSQL user, not a Redis ACL user.
export CELERY_BROKER_URL="${CELERY_BROKER_URL:-redis://:${LAB_PASSWORD}@${LAB_OLD_HOST:-localhost}:${LAB_OLD_PORT:-6379}/0}"

# The prepared venv has macOS symlinks; inside the Linux fixture use the
# interpreter that can import its site-packages instead.
if .venv/bin/python -c 'import celery' >/dev/null 2>&1; then
  PY=".venv/bin/python"
else
  export PYTHONPATH="$PWD/.venv/lib/python3.12/site-packages:$PWD/.feedback${PYTHONPATH:+:$PYTHONPATH}"
  PY="python3"
fi

LOG="${TMPDIR:-/tmp}/event-pause-worker.log"
"$PY" -m celery -A event_pause_check:app worker \
  -Q event-pause-check --concurrency=2 --loglevel=INFO \
  --without-gossip --without-mingle -n event-pause-check@%h \
  --task-events >"$LOG" 2>&1 &
WORKER_PID=$!
trap 'kill "$WORKER_PID" 2>/dev/null || true; wait "$WORKER_PID" 2>/dev/null || true' EXIT

"$PY" .feedback/event_pause_check.py
