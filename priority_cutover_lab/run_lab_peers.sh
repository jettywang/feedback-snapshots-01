#!/usr/bin/env bash
# Multi-container peer topology: invoke the lab with --peers 3.
#   python3 .feedback/lab.py --peers 3 --seconds 240 -- \
#     bash /work/priority_cutover_lab/run_lab_peers.sh
set -euo pipefail
cd /work
export PYTHONPATH=/work
export PCL_SEED_LOW="${PCL_SEED_LOW:-28}"
export PCL_URGENT_MIXED="${PCL_URGENT_MIXED:-60}"
export PCL_URGENT_BENCH="${PCL_URGENT_BENCH:-80}"
export PCL_NORMAL_SLOW="${PCL_NORMAL_SLOW:-16}"
exec python -m priority_cutover_lab.peer
