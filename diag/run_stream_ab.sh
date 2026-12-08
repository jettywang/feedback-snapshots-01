#!/bin/bash
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"; ART=diag/art4; rm -f $ART/*; mkdir -p $ART
nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 & PID=$!
for i in $(seq 1 60); do curl -sf http://127.0.0.1:9292/fast >/dev/null && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null && break; sleep 0.2; done
echo "READY pid=$PID"; curl -s "http://127.0.0.1:9292/warm?80" >/dev/null; grep VmRSS /proc/$PID/status
cap () { local name=$1 ep=$2
  $RUBY diag/loadgen.rb 12 "$name" 8 > $ART/$name.load.out 2>&1 & local lg=$!
  $RUBY diag/streamer.rb 12 "$name" 0.1 > $ART/$name.stream.out 2>&1 & local st=$!
  sleep 2
  $RUBY diag/inspector.rb 10 "$name" 4 "$ep" > $ART/$name.ctl.out 2>&1
  wait $lg $st
  echo "-- $name stream:"; cat $ART/$name.stream.out
}
cap BEFORE /gc
curl -s http://127.0.0.1:9292/tune >/dev/null; echo "GUARD APPLIED (same pid=$PID)"
cap AFTER /gc
echo "PID unchanged=$PID"; curl -s http://127.0.0.1:9292/fast >/dev/null && echo ALIVE
