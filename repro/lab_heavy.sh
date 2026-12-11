#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work PYTHONSAFEPATH=0
echo "=== test_many_small_writes (patched _exec_queued_writes) ==="
timeout 220 python3 -m unittest -v \
  tests.test_tcp.Test_UV_TCP.test_many_small_writes 2>&1 | tail -25
echo "HEAVY_WRAPPER_RC=${PIPESTATUS[0]}"
