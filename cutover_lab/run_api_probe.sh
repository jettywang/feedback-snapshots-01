#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work
python /work/cutover_lab/diag_api.py
echo "APIPROBE_EXIT=$?"
