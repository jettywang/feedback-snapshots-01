#!/usr/bin/env bash
# Entry point executed identically in every lab peer container (LAB_PEER set).
# Peer 0 additionally runs the repo's minitest coverage; all peers then run the
# dependency-free acceptance driver which branches on LAB_PEER.
set -u
cd /work

echo "=== environment ==="
ruby -v
echo "LAB_PEER=${LAB_PEER:-unset} LAB_PEERS=${LAB_PEERS:-unset}"
echo "LAB_OLD_HOST=${LAB_OLD_HOST:-unset}:${LAB_OLD_PORT:-7419}"
echo "LAB_NEW_HOST=${LAB_NEW_HOST:-unset}:${LAB_NEW_PORT:-7419}"

if [ "${LAB_PEER:-0}" = "0" ]; then
  echo "=== delivery unit tests ==="
  ruby -Ilib -Itest test/delivery_test.rb 2>&1 | tail -14 || true
fi

echo "=== acceptance driver ==="
exec ruby acceptance/faktory_delivery_acceptance.rb
