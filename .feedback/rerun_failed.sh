#!/usr/bin/env bash
set -u
cd /work
python .feedback/redis_proxy.py >/tmp/proxy2.log 2>&1 &
PROXY_PID=$!
for i in $(seq 1 30); do
  if python -c "import socket;s=socket.socket();s.settimeout(1);s.connect(('127.0.0.1',6379));s.close()" 2>/dev/null; then break; fi
  sleep 0.5
done
export PATH="/work/.feedback/bin:$PATH"
export PYTHONPATH="/work/.feedback/stubs:/work"
unset RUN_SLOW_TESTS_TOO
which rqworker
python -m pytest \
  tests/test_worker.py::TestWorker::test_worker_configures_socket_timeout \
  tests/test_worker.py::TestWorker::test_worker_ttl_param_resolves_timeout \
  tests/test_worker.py::TestWorkerSubprocess::test_run_access_self \
  tests/test_worker.py::TestWorkerSubprocess::test_run_empty_queue \
  tests/test_worker.py::TestWorkerSubprocess::test_run_scheduled_access_self \
  -q -p no:cacheprovider 2>&1 | tail -30
RC=${PIPESTATUS[0]}
kill $PROXY_PID 2>/dev/null || true
echo "RERUN_RC=$RC"
exit $RC
