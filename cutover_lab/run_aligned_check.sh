#!/usr/bin/env bash
# Full aligned validation: admin path self-check -> cleanup -> smoke -> 500.
set -u
cd /work
export PYTHONPATH=/work
echo "### python: $(python --version 2>&1)"
echo "### kombu: $(python -c 'import kombu; print(kombu.__version__, kombu.__file__)' 2>&1)"
echo "### brokers: old=${LAB_OLD_HOST}:${LAB_OLD_PORT} new=${LAB_NEW_HOST}:${LAB_NEW_PORT} user=${LAB_USER}"

echo "=== [0/4] management API path self-check ==="
python /work/cutover_lab/admin_smoke.py
ADMIN_SMOKE_EXIT=$?
echo "ADMIN_SMOKE_EXIT=$ADMIN_SMOKE_EXIT"
if [ "$ADMIN_SMOKE_EXIT" -ne 0 ]; then
  echo "ADMIN SELF-CHECK FAILED; aborting drill run"
  exit 3
fi

echo "=== [1/4] cleanup all t10-* topology on both brokers ==="
python -m cutover_lab.manage cleanup --prefix t10-
CLEANUP_EXIT=$?
echo "CLEANUP_EXIT=$CLEANUP_EXIT"

echo "=== [2/4] aligned smoke (24 events, shrunk checkpoints) ==="
python /work/cutover_lab/drill.py --mode aligned --events 24 --run-id smoke24
echo "SMOKE_EXIT=$?"

echo "=== [3/4] aligned acceptance (500 numbered events) ==="
python /work/cutover_lab/drill.py --mode aligned --events 500
echo "ALIGNED_EXIT=$?"

echo "=== [4/4] broker topology snapshot after run ==="
python -m cutover_lab.manage snapshot --prefix t10-
echo "=== ALIGNED CHECK SCRIPT DONE ==="
