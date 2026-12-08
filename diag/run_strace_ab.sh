#!/bin/bash
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"; ART=diag/art3; rm -f $ART/*; mkdir -p $ART
nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PID=$!
for i in $(seq 1 60); do curl -sf http://127.0.0.1:9292/fast >/dev/null && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null && break; sleep 0.2; done
echo "READY pid=$PID"; curl -s "http://127.0.0.1:9292/warm?80"; grep VmRSS /proc/$PID/status
cap () { # name ep
  local name=$1 ep=$2
  $RUBY diag/loadgen.rb 12 "$name" 8 > $ART/$name.load.out 2>&1 & local lg=$!
  sleep 2
  timeout 9 strace -f -tt -T -e trace=futex -p $PID -o $ART/$name.strace 2>/dev/null & local tr=$!
  $RUBY diag/inspector.rb 9 "$name" 4 "$ep" > $ART/$name.ctl.out 2>&1
  wait $lg $tr 2>/dev/null || true
  echo "-- $name"; cat $ART/$name.load.out
}
cap BEFORE /gc
echo "APPLY GUARD"; curl -s http://127.0.0.1:9292/tune; echo
cap AFTER /gc
echo "### ANALYSIS"
python3 diag/analyze_strace.py $ART/BEFORE.strace
python3 diag/analyze_strace.py $ART/AFTER.strace
echo "### ctl latencies"; for f in BEFORE AFTER; do echo -n "$f: "; awk '{gsub("ms","",$4); print $4}' diag/$f.ctl.log | sort -n | awk '{a[NR]=$1} END{print "p50="a[int(NR*.5)]"ms p99="a[int(NR*.99)]"ms max="a[NR]"ms n="NR}'; done
echo "SAME PID start=$PID"; curl -s http://127.0.0.1:9292/fast >/dev/null && echo ALIVE
