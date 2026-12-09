#!/usr/bin/env bash
# Host-side verification: starts two disposable loopback redis-server processes
# (requires redis-server on PATH or /opt/homebrew/bin/redis-server).
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-./.venv/bin/python}"
[ -x "$PY" ] || PY=python3
"$PY" -m priority_cutover_lab.acceptance focused
"$PY" -m priority_cutover_lab.acceptance full
