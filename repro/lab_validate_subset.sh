#!/usr/bin/env bash
set -u
cd /work
export PYTHONPATH=/work PYTHONSAFEPATH=0
python3 -m unittest -v \
  tests.test_tcp.Test_UV_TCP.test_queued_small_writes_recover_with_digest_and_cancel_terminal \
  tests.test_tcp.Test_UV_TCP.test_resume_writing_write_different_transport \
  tests.test_tcp.Test_UV_TCP.test_transport_shutdown \
  tests.test_tcp.Test_UV_TCP.test_create_connection_sock_cancel_detaches \
  tests.test_tcp.Test_UV_TCP.test_create_connection_sock_cancel_fd_leak \
  tests.test_tcp.Test_UV_TCP.test_create_server_buffered_1 \
  2>&1 | tail -60
echo "SUBSET_WRAPPER_RC=${PIPESTATUS[0]}"
