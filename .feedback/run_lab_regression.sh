#!/usr/bin/env bash
# Run upstream CLI + worker heartbeat regression inside the Linux lab client.
set -u
cd /work
python .feedback/redis_proxy.py > /work/.feedback/proxy.log 2>&1 &
PROXY_PID=$!
for i in $(seq 1 30); do
  if python -c "import socket;s=socket.socket();s.settimeout(1);s.connect(('127.0.0.1',6379));s.close()" 2>/dev/null; then break; fi
  sleep 0.5
done
export PYTHONPATH="/work/.feedback/stubs:/work/.feedback:${PYTHONPATH:-}"
unset RUN_SLOW_TESTS_TOO
echo "=== pytest test_cli + worker heartbeat/registration tests ==="
python -m pytest \
  tests/test_cli.py \
  tests/test_worker.py::TestWorker::test_heartbeat \
  tests/test_worker.py::TestWorker::test_get_heartbeat_ttl \
  tests/test_worker.py::TestWorker::test_maintain_heartbeats \
  tests/test_worker.py::TestWorker::test_maintain_heartbeats_expires_recreated_worker_key \
  tests/test_worker.py::TestWorker::test_maintain_heartbeats_working_time_from_started_at \
  -q -p no:cacheprovider 2>&1 | tail -80
RC=${PIPESTATUS[0]}
kill $PROXY_PID 2>/dev/null || true
echo "REGRESSION_RC=$RC"
exit $RC
