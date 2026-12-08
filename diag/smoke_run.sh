#!/bin/bash
set -uo pipefail
cd /work
export GEM_HOME=/opt/feedback-gems GEM_PATH=/opt/feedback-gems
RUBY="ruby -I/work/lib"
ART=diag/art; rm -f $ART/*; mkdir -p $ART
export RUBYOPT="-I/work/diag -rgc_observer"
nohup $RUBY bin/puma -C diag/puma.rb > $ART/puma.out 2>&1 &
PID=$!
for i in $(seq 1 50); do curl -sf http://127.0.0.1:9292/fast >/dev/null && curl -sf http://127.0.0.1:9293/gc-stats >/dev/null && break; sleep 0.2; done
echo "ready pid=$PID"
curl -s "http://127.0.0.1:9292/warm?30" | head -c 200; echo
echo "-- gcinfo --"; curl -s http://127.0.0.1:9292/gcinfo | head -c 300; echo
echo "-- one gc control call --"; curl -s -w '\nhttp=%{http_code} time=%{time_total}s\n' http://127.0.0.1:9293/gc
echo "-- burst gc-stats --"; $RUBY diag/burst.rb /gc-stats 5
echo "-- tune --"; curl -s http://127.0.0.1:9292/tune | head -c 400; echo
echo "-- gc after guard (expect 409) --"; curl -s -w '\nhttp=%{http_code} time=%{time_total}s\n' http://127.0.0.1:9293/gc
echo "-- gc-stats still works --"; curl -s -w ' http=%{http_code}\n' http://127.0.0.1:9293/gc-stats -o /dev/null
sleep 1
echo "-- gc events log --"; head -8 $ART/gc_events.log; echo "lines=$(wc -l < $ART/gc_events.log)"
kill $PID 2>/dev/null
