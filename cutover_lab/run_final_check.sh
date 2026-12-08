#!/usr/bin/env bash
# Decisive T10 evidence run in the Linux lab fixture (one invocation so the
# two RabbitMQ generations and all live state are shared):
#   1) aligned reference drill with 500 numbered events (acceptance gates)
#   2) legacy naive-reload reproduction (red symptoms) with 500 events
set -u
cd /work
export PYTHONPATH=/work
echo "### python: $(python --version 2>&1)"
echo "### kombu: $(python -c 'import kombu; print(kombu.__version__, kombu.__file__)' 2>&1)"
echo "### brokers: old=${LAB_OLD_HOST}:${LAB_OLD_PORT} new=${LAB_NEW_HOST}:${LAB_NEW_PORT} user=${LAB_USER}"

echo "=== [1/2] ALIGNED acceptance (500 numbered events) ==="
python /work/cutover_lab/drill.py --mode aligned --events 500
echo "ALIGNED_EXIT=$?"

echo "=== [2/2] LEGACY naive-reload reproduction (500 events) ==="
python /work/cutover_lab/drill.py --mode legacy --events 500
echo "LEGACY_EXIT=$?"

echo "=== FINAL CHECK DONE ==="
