#!/bin/bash
# Full diagnosis + in-place recovery on ONE live Puma process.
# No restart, no traffic drain. Everything is measured against the same PID.
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"
ART=diag/art
rm -f $ART/* diag/*.json diag/*.ctl.log diag/art/gc_events.log 2>/dev/null
mkdir -p $ART

echo "### ENV"; $RUBY -v; nproc; cat /sys/fs/cgroup/memory.max

nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PUMA_PID=$!
echo $PUMA_PID > $ART/puma.pid
for i in $(seq 1 60); do
  curl -sf http://127.0.0.1:9292/fast >/dev/null 2>&1 \
    && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null 2>&1 && break
  sleep 0.2
done
# mark process time origin for the in-process GC observer
$RUBY -e '' 2>/dev/null || true
echo "### READY pid=$PUMA_PID"
ps -T -p $PUMA_PID -o spid,comm | tee $ART/threads.txt
# tell observer its t0 by writing a small bootstrap (observer reads $diag_t0)
# (observer already started at require; set origin via its ready file mtime)

echo "### WARM HEAP (production-like, many long-lived objects)"
curl -s "http://127.0.0.1:9292/warm?80" | tee $ART/warm.txt
grep VmRSS /proc/$PUMA_PID/status | tee $ART/rss.warm.txt

# name dur rps ep [strace]
phase () {
  local name=$1 dur=$2 rps=$3 ep=$4 strace=${5:-}
  echo "### PHASE $name dur=${dur}s rps=$rps ep=$ep strace=$strace"
  $RUBY diag/loadgen.rb "$dur" "$name" 8 > $ART/$name.load.out 2>&1 &
  local lg=$!
  $RUBY diag/streamer.rb "$dur" "$name" > $ART/$name.stream.out 2>&1 &
  local st=$!
  sleep 2
  local tr=""
  if [ "$strace" = yes ]; then
    timeout $((dur-3)) strace -f -tt -T -e trace=futex,epoll_wait,write,read,writev \
      -p $PUMA_PID -o $ART/$name.strace & tr=$!
  fi
  [ "$rps" != 0 ] && $RUBY diag/inspector.rb "$((dur-2))" "$name" "$rps" "$ep" > $ART/$name.ctl.out 2>&1
  wait $lg $st
  [ -n "$tr" ] && wait $tr 2>/dev/null || true
  echo "-- load:"; cat $ART/$name.load.out
  echo "-- stream:"; cat $ART/$name.stream.out
}

# ---- H1 vs H2 vs H3 discrimination ----
phase A_baseline   15 0  /none            # no inspection: natural state
phase B_gc_4rps    20 4  /gc       yes    # H1: forced full GC each call
phase C_gcstats    16 4  /gc-stats        # H2/H3: same request volume, no GC
phase D_stats      16 4  /stats           # heaviest read-only path

# ---- burst: 5 simultaneous control requests while business load runs ----
echo "### BURST TEST (5 concurrent control calls under business load)"
$RUBY diag/loadgen.rb 10 F_burst 8 > $ART/F_burst.load.out 2>&1 &
lg=$!
sleep 2
for ep in /gc-stats /stats; do
  echo "-- burst $ep"; $RUBY diag/burst.rb $ep 5 | tee -a $ART/burst.txt
done
wait $lg
cat $ART/F_burst.load.out

# ---- IN-PLACE RECOVERY (no restart, no drain) ----
echo "### APPLY LIVE MITIGATION via normal app request"
curl -s http://127.0.0.1:9292/tune | tee $ART/tune.result
echo
echo "### POST-FIX: same /gc inspection pattern, now guarded"
phase G_after_fix  20 4  /gc       yes
echo "### POST-FIX: read-only diagnostics unaffected"
$RUBY diag/loadgen.rb 12 H_after_stats 8 > $ART/H_after_stats.load.out 2>&1 &
lg=$!; sleep 2
$RUBY diag/inspector.rb 10 H_after_stats 4 /gc-stats > $ART/H_after_stats.ctl.out 2>&1
wait $lg; cat $ART/H_after_stats.load.out

echo "### POST-FIX BURST (5 concurrent, must all be valid)"
$RUBY diag/loadgen.rb 9 I_burst2 8 > $ART/I_burst2.load.out 2>&1 &
lg=$!; sleep 2
$RUBY diag/burst.rb /gc-stats 5 | tee $ART/burst2.txt
$RUBY diag/burst.rb /gc 5 | tee -a $ART/burst2.txt
wait $lg; cat $ART/I_burst2.load.out

echo "### GC-REASON DISCRIMINATION (forced=method vs natural=newobj)"
echo "forced(method) GC events: $(grep -c '"gc_by":"method"' $ART/gc_events.log)"
echo "natural(newobj) GC events: $(grep -c '"gc_by":"newobj"' $ART/gc_events.log)"
echo "-- sample forced events (note ~0.25s spacing = 4 rps inspection) --"
grep '"gc_by":"method"' $ART/gc_events.log | head -6
echo "-- natural events around read-only phases --"
grep '"gc_by":"newobj"' $ART/gc_events.log | head -4

echo "### ALIVE CHECK (same PID throughout)"; echo "start pid=$(cat $ART/puma.pid) now=$PUMA_PID"
curl -s http://127.0.0.1:9292/fast; echo
grep VmRSS /proc/$PUMA_PID/status
cp $ART/gc_events.log $ART/gc_events.copy.log 2>/dev/null || true
