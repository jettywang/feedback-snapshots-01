#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work
python /work/cutover_lab/diag_curl.py
echo "CURLPROBE_EXIT=$?"
