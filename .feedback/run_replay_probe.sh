#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CELERY_BROKER_URL="${CELERY_BROKER_URL:-redis://:${LAB_PASSWORD}@${LAB_OLD_HOST:-localhost}:${LAB_OLD_PORT:-6379}/0}"
if .venv/bin/python -c 'import celery' >/dev/null 2>&1; then
  PY=".venv/bin/python"
else
  export PYTHONPATH="$PWD/.venv/lib/python3.12/site-packages:$PWD/.feedback${PYTHONPATH:+:$PYTHONPATH}"
  PY="python3"
fi
"$PY" .feedback/replay_probe.py
