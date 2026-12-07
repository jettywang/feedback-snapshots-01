#!/usr/bin/env bash
# Reproduce the whole customer-ID provenance evidence pipeline.
# Usage: bash customer-id-evidence/run_all.sh
set -euo pipefail

EVID_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WS_ROOT="$(cd "$EVID_DIR/.." && pwd)"
PY="$WS_ROOT/.venv/bin/python"
SRC="$EVID_DIR/src"
EV="$EVID_DIR/evidence"
FX="$EVID_DIR/fixtures"

export PYTHONPATH="$WS_ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$EV" "$FX" "$EVID_DIR/verification" "$EVID_DIR/lo-render"

echo '[1/6] build two normal XLS fixtures (A and B)'
"$PY" "$SRC/build_fixtures.py" > "$EV/build_fixtures.log" 2>&1
tail -n 5 "$EV/build_fixtures.log"

echo '[2/6] surgical one-cell format mutation of A!A3'
"$PY" "$SRC/mutate_one_format.py"

echo '[3/6] formatter gate self-test + raw BIFF record audits'
"$PY" "$SRC/display_recompute.py" > "$EV/formatter_selftest.json"
for f in customer_ids_a customer_ids_b customer_ids_a_mutated_one_format; do
  "$PY" "$SRC/biff_audit.py" "$FX/$f.xls" > "$EV/biff_audit_$f.json"
done

echo '[4/6] dual-mode xlrd extraction and comparison report'
"$PY" "$SRC/extract_evidence.py"

echo '[5/6] full verification (assertions + LibreOffice render cross-check + xlrd 1.2)'
"$PY" "$SRC/verify_all.py"

echo '[6/6] done'
echo "Key deliverables:"
echo "  $EV/comparison.md"
echo "  $EV/comparison.csv"
echo "  $EV/evidence_report.json"
echo "  $EV/xlrd_raw_snapshots.json"
echo "  $EV/mutation_audit.json"
echo "  $EVID_DIR/verification/verification_summary.md"
