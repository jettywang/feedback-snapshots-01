#!/bin/bash
# Single long-lived invocation: ONE Puma process is kept alive across all
# phases so every action is correlated against the same live instance.
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"
ART=diag/art
mkdir -p $ART

echo "### ENV"; $RUBY -v; nproc
$RUBY -e "require 'puma'; require 'nio4r'; puts 'puma ' + Puma::Const::PUMA_VERSION"

###############################################################################
# 0. Start the live instance (never restarted afterwards)
###############################################################################
nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PUMA_PID=$!
echo "PUMA_PID=$PUMA_PID"
for i in $(seq 1 50); do
  curl -sf http://127.0.0.1:9292/fast >/dev/null 2>&1 \
    && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null 2>&1 && break
  sleep 0.2
done
echo "### READY"; curl -s http://127.0.0.1:9292/fast
ps -T -p $PUMA_PID -o spid,comm > $ART/threads.txt
cat $ART/threads.txt

run_phase () { # name duration rps endpoint extra
  local name=$1 dur=$2 rps=$3 ep=$4 extra=${5:-}
  echo "### PHASE $name (dur=${dur}s rps=$rps ep=$ep $extra)"
  $RUBY diag/loadgen.rb "$dur" "$name" 8 "$extra" > $ART/$name.load.out 2>&1 &
  local LG=$!
  sleep 2
  if [ "$rps" != "0" ]; then
    $RUBY diag/inspector.rb "$((dur-2))" "$name" "$rps" "$ep" > $ART/$name.ctl.out 2>&1
  fi
  wait $LG
  cat $ART/$name.load.out
}

###############################################################################
# 1. Baseline: business traffic, NO inspection
###############################################################################
run_phase A_baseline 15 0 /none

###############################################################################
# 2. Inspection hammering /gc at ~4 rps (the reported symptom)
###############################################################################
run_phase B_gc_4rps 20 4 /gc

###############################################################################
# 3. Read-only inspection /gc-stats at ~4 rps (no forced GC)
###############################################################################
run_phase C_stats_4rps 20 4 /gc-stats

###############################################################################
# 4. /stats at ~4 rps (largest read-only payload, thread introspection)
###############################################################################
run_phase D_stats_full 20 4 /stats

echo "### INSTANCE STILL ALIVE (no restart):"; curl -s http://127.0.0.1:9292/fast
ps -T -p $PUMA_PID -o spid,comm | tail -n +2 | wc -l
echo $PUMA_PID > $ART/puma.pid
