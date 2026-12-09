#!/usr/bin/env bash
# Run the T26 full acceptance drill inside the Linux laboratory client.
# The fixture provisions LAB_OLD_HOST/PORT and LAB_NEW_HOST/PORT (two Redis 7).
set -euo pipefail
cd /work
export PYTHONPATH=/work
# Keep the container-bound run comfortably inside the 240 s lab command limit.
export PCL_SEED_LOW="${PCL_SEED_LOW:-28}"
export PCL_URGENT_MIXED="${PCL_URGENT_MIXED:-60}"
export PCL_URGENT_BENCH="${PCL_URGENT_BENCH:-80}"
export PCL_NORMAL_SLOW="${PCL_NORMAL_SLOW:-16}"
exec python -m priority_cutover_lab.acceptance live
