#!/bin/bash
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"; ART=diag/art2; rm -f $ART/*; mkdir -p $ART

nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PID=$!; echo $PID > $ART/pid
for i in $(seq 1 60); do curl -sf http://127.0.0.1:9292/fast >/dev/null && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null && break; sleep 0.2; done
echo "### READY pid=$PID (never restarted)"
curl -s "http://127.0.0.1:9292/warm?80" > $ART/warm.txt; cat $ART/warm.txt
grep VmRSS /proc/$PID/status

phase () { local name=$1 dur=$2 rps=$3 ep=$4
  echo "### PHASE $name dur=${dur}s rps=$rps ep=$ep"
  $RUBY diag/loadgen.rb "$dur" "$name" 8 > $ART/$name.load.out 2>&1 & local lg=$!
  $RUBY diag/streamer.rb "$dur" "$name" > $ART/$name.stream.out 2>&1 & local st=$!
  sleep 2
  [ "$rps" != 0 ] && $RUBY diag/inspector.rb "$((dur-2))" "$name" "$rps" "$ep" > $ART/$name.ctl.out 2>&1
  wait $lg $st
  echo -n "load:   "; cat $ART/$name.load.out
  echo -n "stream: "; cat $ART/$name.stream.out
}

phase A_baseline 15 0 /none
phase B_gc_bad   18 4 /gc
echo "### APPLY GUARD (in-place, no restart, no drain)"
curl -s http://127.0.0.1:9292/tune > $ART/tune.json; cat $ART/tune.json; echo
phase C_gc_guarded 18 4 /gc
phase D_gcstats    15 4 /gc-stats

echo "### BURST x3 under load (5 concurrent each)"
$RUBY diag/loadgen.rb 12 E_burst 8 > $ART/E.load.out 2>&1 & lg=$!; sleep 2
for ep in /gc-stats /stats /gc; do $RUBY diag/burst.rb $ep 5 | tee -a $ART/bursts.txt; done
wait $lg; cat $ART/E.load.out
echo "### SAME PID: start=$(cat $ART/pid) now=$PID"; curl -s http://127.0.0.1:9292/fast >/dev/null && echo ALIVE
