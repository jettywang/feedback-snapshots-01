#!/usr/bin/env bash
# Repeatable archive drill. All exercise databases live under $TMPDIR;
# the source database is only ever opened read-only by copy/verify steps.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${ARCHIVE_DRILL_ROOT:-$TMPDIR/archive_drill}"
RUN_A="$ROOT/run-A-injected-failure"
RUN_B="$ROOT/run-B-clean-rerun"
HANDOFF="$HERE/handoff"

mkdir -p "$RUN_A" "$RUN_B" "$HANDOFF"
SOURCE="$ROOT/source_cases.db"
REVIEW_A="$RUN_A/review.db"
REVIEW_B="$RUN_B/review.db"
LOG="$HANDOFF/drill.log"
: > "$LOG"

log() { printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG"; }

log "drill root: $ROOT"
log "step 1/6 build source database (constraints preserved)"
python3 "$HERE/make_source.py" "$SOURCE" 2>&1 | tee -a "$LOG"
SRC_BEFORE=$(shasum -a 256 "$SOURCE" | awk '{print $1}')

log "step 2/6 review copy WITH injected failure (expected non-zero)"
set +e
OUT=$(python3 "$HERE/make_review_copy.py" "$SOURCE" "$REVIEW_A" \
    --inject-failure 2>&1)
RC_A=$?
set -e
printf '%s\n' "$OUT" | tee -a "$LOG"
log "run-A exit code: $RC_A (3 = a table failed, evidence for others kept)"
[ "$RC_A" -eq 3 ] || { echo "expected failure run exit 3" >&2; exit 10; }

log "step 3/6 repeat the copy WITHOUT failure (clean rerun)"
python3 "$HERE/make_review_copy.py" "$SOURCE" "$REVIEW_B" 2>&1 | tee -a "$LOG"

log "step 4/6 verify both copies and write the two review records"
set +e
OUT=$(python3 "$HERE/verify.py" "$SOURCE" "$REVIEW_A" 2>&1)
RC_VA=$?
printf '%s\n' "$OUT" | tee -a "$LOG"
OUT=$(python3 "$HERE/verify.py" "$SOURCE" "$REVIEW_B" 2>&1)
RC_VB=$?
printf '%s\n' "$OUT" | tee -a "$LOG"
set -e
# run-A: RR-001 pass, RR-002 pass -> exit 0; run-B: RR-002 not applicable fail -> 4
log "verify exit codes: run-A=$RC_VA run-B=$RC_VB (4 expected on clean run)"
[ "$RC_VA" -eq 0 ] || { echo "failure-run verification must pass" >&2; exit 11; }
[ "$RC_VB" -eq 4 ] || { echo "clean-run RR-002 expected not-applicable fail" >&2; exit 12; }

log "step 5/6 prove source unchanged and integrity intact"
SRC_AFTER=$(shasum -a 256 "$SOURCE" | awk '{print $1}')
[ "$SRC_BEFORE" = "$SRC_AFTER" ] || { echo "source database changed" >&2; exit 13; }
sqlite3 "file:$SOURCE?mode=ro" "PRAGMA integrity_check;" | tee -a "$LOG"

log "step 6/6 finalise read-only review databases and build handoff"
chmod 0444 "$REVIEW_A" "$REVIEW_B"
python3 "$HERE/make_report.py" "$SOURCE" "$REVIEW_A" "$REVIEW_B" "$HANDOFF" \
    2>&1 | tee -a "$LOG"
chmod 0444 "$HANDOFF"/*.csv "$HANDOFF"/*.json 2>/dev/null || true

log "source sha256: $SRC_AFTER"
log "read-only review db A (failure evidence): $REVIEW_A"
log "read-only review db B (clean handoff):     $REVIEW_B"
log "handoff report: $HANDOFF/REPORT.md"
log "DRILL COMPLETE"
