#!/usr/bin/env bash
# Run the hot-switch experiment under strace, sampling timer/epoll syscalls at
# kernel level. The in-process timer-heap sampler in experiment.py provides the
# Python-level "perf timer sample" dataset; this log is the kernel-side
# cross-check (wall-clock timestamps align with the records' wall_time).
set -u
cd /work || exit 2
PY=/opt/feedback-venv/bin/python
TAG="lab-strace-$(date +%Y%m%d-%H%M%S)"
EVID="verification/hot_keepalive_switch/evidence/${TAG}"
mkdir -p "$EVID"
export KA_EVIDENCE_DIR="/work/${EVID}"
export KA_SCALE="${KA_SCALE:-1}"
echo "EVIDENCE_DIR=/work/${EVID}"
strace -f -tt -T \
  -e trace=epoll_wait,epoll_pwait,epoll_pwait2,clock_nanosleep,timerfd_create,timerfd_settime \
  -o "${EVID}/strace-timers.log" \
  "$PY" /work/verification/hot_keepalive_switch/experiment.py
RC=$?
echo "EXPERIMENT_RC=${RC}"
echo "STRACE_LINES=$(wc -l < "${EVID}/strace-timers.log" 2>/dev/null || echo 0)"
echo "--- timer syscall samples (last 15) ---"
grep -E 'timerfd_settime|clock_nanosleep' "${EVID}/strace-timers.log" 2>/dev/null | tail -15
exit "${RC}"
