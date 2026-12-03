#!/usr/bin/env bash
# One-command, network-free reproducible drill across both backends.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
"$PY" process_drill/drill.py asyncio >process_drill/results/asyncio.stdout.txt 2>process_drill/results/asyncio.err.txt
"$PY" process_drill/drill.py trio   >process_drill/results/trio.stdout.txt   2>process_drill/results/trio.err.txt
"$PY" process_drill/make_table.py >/dev/null
echo "OK -> process_drill/results/decision_table.md"
