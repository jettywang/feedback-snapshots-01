#!/usr/bin/env bash
# Reproduce the naive reload symptoms (red evidence) with 500 events.
set -u
cd /work
export PYTHONPATH=/work
echo "### python: $(python --version 2>&1)"
echo "=== legacy naive reproduction (500 events) ==="
python /work/cutover_lab/drill.py --mode legacy --events 500
echo "LEGACY_EXIT=$?"
echo "=== LEGACY CHECK SCRIPT DONE ==="
