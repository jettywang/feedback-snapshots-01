#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work PYTHONSAFEPATH=0
echo "=== test_pipes + test_unix on patched build ==="
timeout 220 python3 -m unittest tests.test_pipes tests.test_unix 2>&1 | tail -30
echo "PIPE_WRAPPER_RC=${PIPESTATUS[0]}"
