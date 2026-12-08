#!/usr/bin/env bash
# Entry point used by: python3 .feedback/lab.py --seconds 240 -- bash /work/drill/run_in_lab.sh
set -uo pipefail
cd /work || exit 2
export PYTHONPATH=/work${PYTHONPATH:+:$PYTHONPATH}
export DRILL_OUT=/work/drill/out
export PYTHONUNBUFFERED=1
exec /opt/feedback-venv/bin/python -m drill.run_drill "$@"
