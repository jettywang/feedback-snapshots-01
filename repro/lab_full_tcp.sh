#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work PYTHONSAFEPATH=0
echo "=== full Test_UV_TCP on patched build ==="
timeout 225 python3 -m unittest tests.test_tcp.Test_UV_TCP 2>&1 | tail -35
echo "FULL_TCP_WRAPPER_RC=${PIPESTATUS[0]}"
