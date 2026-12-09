#!/usr/bin/env bash
# Submit the T36 cutover drill to the isolated Linux lab fixture.
#
#   ./cutover_drill/run_lab.sh           # full self-contained drill (1 peer)
#   ./cutover_drill/run_lab.sh smoke     # connectivity probe
#   PEERS=3 ./cutover_drill/run_lab.sh   # orchestrator + 2 load peers
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"
MODE="${1:-full}"
if [ "$MODE" = "smoke" ]; then
  exec python3 .feedback/lab.py --seconds 120 -- python -m cutover_drill.entry smoke
fi
exec python3 .feedback/lab.py --peers "${PEERS:-1}" --seconds "${SECONDS:-240}" \
  -- python -m cutover_drill.entry full
