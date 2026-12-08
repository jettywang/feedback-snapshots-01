#!/usr/bin/env bash
# Reproduce the T28 pipeline cutover acceptance in the prepared Linux lab.
#
# From the repository root on the host (the feedback lab fixture must be
# running; .feedback/lab.py drops a request into .lab/ and waits for the
# laboratory worker in the sysstore Lima VM):
#
#   bash acceptance/run_lab.sh
#
# The single invocation provisions two independent PostgreSQL 17 containers
# (LAB_OLD_HOST / LAB_NEW_HOST) and TWO client peers sharing this worktree:
#   peer 0 -> acceptance/run_acceptance.py orchestrator + writer under test
#   peer 1 -> continuous normal production line (load container)
#
# Machine verdict: acceptance/runs/<LAB_EXPERIMENT>/report.json
# Stable copy:     acceptance/latest-report.json
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 .feedback/lab.py --peers 2 --seconds 220 -- \
  python acceptance/run_acceptance.py
