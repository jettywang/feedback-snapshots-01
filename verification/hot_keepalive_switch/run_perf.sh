#!/usr/bin/env bash
# Run the hot-switch experiment under perf sampling and emit a report summary.
# perf_event_open is allowed by the fixture seccomp profile; the functional
# pass/fail comes from experiment.py itself.
set -u
cd /work || exit 2
PY=/opt/feedback-venv/bin/python
TAG="lab-perf-$(date +%Y%m%d-%H%M%S)"
EVID="verification/hot_keepalive_switch/evidence/${TAG}"
mkdir -p "$EVID"
export KA_EVIDENCE_DIR="/work/${EVID}"
export KA_SCALE="${KA_SCALE:-1}"
echo "EVIDENCE_DIR=/work/${EVID}"
perf record -q -o "${EVID}/perf.data" -e cycles:u -- \
  "$PY" /work/verification/hot_keepalive_switch/experiment.py
RC=$?
echo "EXPERIMENT_RC=${RC}"
if [ -s "${EVID}/perf.data" ]; then
  perf report -i "${EVID}/perf.data" --stdio --no-children -g none 2>/dev/null | head -45 \
    > "${EVID}/perf-report.txt" || true
  echo "--- perf report head ---"
  head -45 "${EVID}/perf-report.txt"
fi
exit "${RC}"
