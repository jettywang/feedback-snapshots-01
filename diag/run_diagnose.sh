#!/bin/bash
# ONE live Puma process for the entire diagnosis; never restarted, never drained.
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"
ART=diag/art
rm -f $ART/* diag/*.json diag/*.ctl.log 2>/dev/null; mkdir -p $ART

echo "### ENV"; $RUBY -v; nproc
$RUBY -e "require 'puma'; require 'nio4r'; puts 'puma ' + Puma::Const::PUMA_VERSION"

nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PUMA_PID=$!
echo $PUMA_PID > $ART/puma.pid
for i in $(seq 1 50); do
  curl -sf http://127.0.0.1:9292/fast >/dev/null 2>&1 \
    && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null 2>&1 && break
  sleep 0.2
done
echo "### READY pid=$PUMA_PID"
ps -T -p $PUMA_PID -o spid,comm | tee $ART/threads.txt

echo "### WARM HEAP"; curl -s "http://127.0.0.1:9292/warm?80"; curl -s http://127.0.0.1:9292/gcinfo; echo
grep VmRSS /proc/$PUMA_PID/status | tee $ART/rss.after_warm.txt

# phase name duration rps endpoint trace
run_phase () {
  local name=$1 dur=$2 rps=$3 ep=$4 trace=${5:-}
  echo "### PHASE $name dur=${dur}s rps=$rps ep=$ep trace=$trace"
  $RUBY diag/loadgen.rb "$dur" "$name" 8 > $ART/$name.load.out 2>&1 &
  local LG=$!
  $RUBY diag/streamer.rb "$dur" "$name" > $ART/$name.stream.out 2>&1 &
  local ST=$!
  sleep 2
  if [ "$trace" = "strace" ]; then
    timeout $((dur-3)) strace -f -tt -T -e trace=futex,epoll_wait,write,read,writev,readv \
      -p $PUMA_PID -o $ART/$name.strace &
    local TR=$!
  fi
  [ "$rps" != "0" ] && $RUBY diag/inspector.rb "$((dur-2))" "$name" "$rps" "$ep" > $ART/$name.ctl.out 2>&1
  wait $LG $ST
  [ "${TR:-}" ] && wait $TR 2>/dev/null || true
  echo "-- load:"; cat $ART/$name.load.out
  echo "-- stream:"; cat $ART/$name.stream.out
}

run_phase A_baseline    18 0  /none
run_phase B_gc_4rps     24 4  /gc        strace
run_phase C_gcstats     20 4  /gc-stats
run_phase D_stats       20 4  /stats

echo "### PERF SAMPLING DURING SUSTAINED /gc (cpu-clock, all threads)"
$RUBY diag/loadgen.rb 18 E_perf 8 > $ART/E_perf.load.out 2>&1 &
LP=$!
sleep 2
perf record -e cpu-clock -F 99 -g -p $PUMA_PID -o $ART/perf.data -- sleep 14 2>$ART/perf.err || true
$RUBY diag/inspector.rb 14 E_perf 4 /gc > $ART/E_perf.ctl.out 2>&1
wait $LP
cat $ART/E_perf.load.out
perf report -i $ART/perf.data --stdio 2>/dev/null | head -40 > $ART/perf.report.txt
head -40 $ART/perf.report.txt

echo "### STILL ALIVE (same pid, no restart, no drain)"; curl -s http://127.0.0.1:9292/fast; echo
grep VmRSS /proc/$PUMA_PID/status
