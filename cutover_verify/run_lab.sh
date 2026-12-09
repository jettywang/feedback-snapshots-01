#!/usr/bin/env bash
# Submit the T12 three-peer cutover acceptance to the isolated Linux lab.
#
# Run from the prepared feedback workspace (repository root containing
# .feedback/lab.py and the .lab/ mailbox):
#
#   ./cutover_verify/run_lab.sh            # 3 peer containers, 240s budget
#   PEERS=1 ./cutover_verify/run_lab.sh   # single orchestrator process
#   T12_ROUNDS=6 SECONDS=240 ./cutover_verify/run_lab.sh
#
# Each peer runs .feedback/t12_cutover.py against the fresh private
# LAB_OLD_* / LAB_NEW_* PostgreSQL pair.  The workspace's Linux-compiled
# extensions (copied from the lab image overlay) let the patched /work
# asyncpg source be imported via PYTHONPATH=/work.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PEERS="${PEERS:-3}"
SECONDS="${SECONDS:-240}"
ROUNDS="${T12_ROUNDS:-3}"

exec python3 .feedback/lab.py \
  --peers "${PEERS}" \
  --seconds "${SECONDS}" \
  -- sh -c 'PYTHONPATH=/work T12_ROUNDS="'"${ROUNDS}"'" python .feedback/t12_cutover.py --peer "$LAB_PEER"'
