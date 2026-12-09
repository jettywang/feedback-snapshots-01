#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-./.venv/bin/python}"
[ -x "$PY" ] || PY=python3
exec "$PY" -m pytest t/unit/test_priority_cutover_lab.py -q "$@"
