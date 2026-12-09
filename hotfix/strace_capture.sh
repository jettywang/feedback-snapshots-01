#!/bin/bash
# Capture sendfile(2) calls for kernel-mode range downloads vs block reads.
set -u
cd /work
PY=/opt/feedback-venv/bin/python
ROOT=/tmp/lab-strace
rm -rf "$ROOT"; mkdir -p "$ROOT"
export PYTHONPATH=/work:/work/hotfix
LAB_DATA=$ROOT/data.bin LAB_READY=$ROOT/ready LAB_STOP=$ROOT/stop \
LAB_PAUSE=$ROOT/pause LAB_INITIAL_BLOCKS=160 LAB_GROW_INTERVAL=0.1 \
$PY hotfix/grower.py >"$ROOT/grower.out" 2>&1 &
GPID=$!
for i in $(seq 1 100); do [ -f "$ROOT/ready" ] && break; sleep 0.1; done

LAB_DATA=$ROOT/data.bin LAB_EVENTS=$ROOT/events.jsonl \
timeout 30 strace -f -qq -e trace=sendfile -o /work/hotfix/strace-sendfile.log \
  $PY -m gunicorn scenario_app:app --bind 127.0.0.1:18097 \
  --worker-class gthread --workers 1 --threads 8 --worker-connections 32 \
  --timeout 60 --pid "$ROOT/gun.pid" --access-logfile "$ROOT/access.log" \
  --error-logfile "$ROOT/error.log" --log-level info --chdir /work/hotfix \
  >"$ROOT/gun.out" 2>&1 &
for i in $(seq 1 120); do curl -s -m 2 http://127.0.0.1:18097/health >/dev/null 2>&1 && break; sleep 0.25; done
echo "health check done"

$PY - <<'PY'
import socket
def get(mode, rng):
    s = socket.create_connection(("127.0.0.1", 18097), 10)
    s.settimeout(20)
    s.sendall(("GET /range HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
               "Range: %s\r\nX-Mode: %s\r\n\r\n" % (rng, mode)).encode())
    n = 0
    while True:
        d = s.recv(131072)
        if not d:
            break
        n += len(d)
    print("CLIENT", mode, rng, "wire_bytes", n, flush=True)
get("kernel", "bytes=0-1048575")
get("blocks", "bytes=0-1048575")
get("kernel", "bytes=0-4194303")
get("wrapper", "bytes=0-2097151")
PY
sleep 2
MPID=$(cat "$ROOT/gun.pid" 2>/dev/null || echo "")
[ -n "$MPID" ] && kill -TERM "$MPID" 2>/dev/null
sleep 2
[ -n "$MPID" ] && kill -KILL "$MPID" 2>/dev/null
touch "$ROOT/stop" 2>/dev/null; kill "$GPID" 2>/dev/null
sleep 1
echo "=== sendfile trace (counts) ==="
grep -E "sendfile\(" /work/hotfix/strace-sendfile.log | sed -E 's/^([0-9]+ +)?sendfile\([0-9]+, [0-9]+, (0x[0-9a-f]+|\[[^]]*\]|NULL), ([0-9]+)\) = ([0-9-]+).*/tid=\1 count=\3 ret=\4/' | head -40
echo "=== raw tail ==="
tail -15 /work/hotfix/strace-sendfile.log
echo "=== gunicorn error tail ==="
tail -8 "$ROOT/error.log" 2>/dev/null
