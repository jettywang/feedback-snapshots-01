#!/usr/bin/env bash
# Reproduce the deployment-path divergence diagnosis end to end, fully offline.
# Usage: ./run_demo.sh
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "$LAB_DIR/.." && pwd)"
PY="${PYTHON:-$WORKSPACE/.venv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi

mkdir -p "$LAB_DIR/evidence" "$LAB_DIR/logs"
: > "$LAB_DIR/logs/load-records.jsonl"

echo "== [1/5] build two small wheels (offline, stdlib zipfile) =="
"$PY" "$LAB_DIR/build_wheels.py"

echo "== [2/5] install via the repository installer with three scheme mappings =="
"$PY" "$LAB_DIR/install_mappings.py"

echo "== [3/5] collect wheel declarations + disk files + launcher bytes =="
"$PY" "$LAB_DIR/collect_materials.py"

echo "== [4/5] re-open and verify every installed RECORD =="
"$PY" "$LAB_DIR/reopen_records.py"

echo "== [5/5] run the five runtime configurations =="
for cfg in worker.old worker.stage-helper worker.mixed worker.new worker.missing; do
  echo "---- scenario $cfg ----"
  "$PY" "$LAB_DIR/run_scenario.py" "$LAB_DIR/configs/$cfg.json"
done

cp "$LAB_DIR/logs/load-records.jsonl" "$LAB_DIR/evidence/06-load-records.jsonl"
echo
echo "DEMO COMPLETE. Evidence in $LAB_DIR/evidence/"
echo "  01-wheel-declarations.txt   WHEEL/METADATA/entry_points/wheel RECORD"
echo "  02-mapping-trace.txt        installer process trace + scheme mapping table"
echo "  03-disk-and-launchers.txt   real files + generated launcher source"
echo "  04-record-reopen.txt       RECORD re-open, resolve and hash verification"
echo "  05-scenario-worker.*.txt   per-config runtime selection evidence"
echo "  06-load-records.jsonl      raw load-location records"
