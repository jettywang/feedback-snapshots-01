#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work
export PYTHONSAFEPATH=0
echo "=== uvloop import (patched inplace) ==="
python3 -c "import uvloop; print('UV', uvloop.__version__, uvloop.__file__)"
python3 -c "import OpenSSL; print('OPENSSL', OpenSSL.__version__)" 2>/dev/null || echo NO_OPENSSL
echo "=== new R092 regression test (uvloop) ==="
python3 -m unittest \
  tests.test_tcp.Test_UV_TCP.test_queued_small_writes_recover_with_digest_and_cancel_terminal \
  -v 2>&1 | tail -45
echo "TEST_WRAPPER_RC=${PIPESTATUS[0]}"
