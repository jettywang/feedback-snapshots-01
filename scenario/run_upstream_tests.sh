#!/usr/bin/env bash
# Run the repository's own mutate/client tests inside a lab peer against the
# lab OLD broker. test/helper.rb hardcodes localhost:7419, so a small TCP
# forwarder relays 127.0.0.1:7419 -> LAB_OLD_HOST:7419. The lab image does not
# ship simplecov; a no-op stub is prepended to the load path, and a tiny
# Numeric#minutes stub replaces ActiveSupport's time core extension used by
# test/mutate_test.rb's perform_in(12.minutes, ...). Each test file runs in its
# own ruby process (ruby treats only the first file argument as the script).
set -u
cd /work
ruby -rsocket -e '
require "socket"
up = ENV.fetch("LAB_OLD_HOST")
port = ENV["LAB_OLD_PORT"] || "7419"
srv = TCPServer.new("127.0.0.1", 7419)
loop do
  client = srv.accept
  begin
    upstream = TCPSocket.new(up, port)
  rescue StandardError
    client.close
    next
  end
  Thread.new(client, upstream) do |a, b|
    begin; IO.copy_stream(a, b); b.close; rescue StandardError; end
  end
  Thread.new(client, upstream) do |a, b|
    begin; IO.copy_stream(b, a); rescue StandardError; end
    begin; a.close; b.close; rescue StandardError; end
  end
end
' &
FWD=$!
sleep 2
RC=0
for tf in test/mutate_test.rb test/client_test.rb; do
  echo "===== UPSTREAM $tf ====="
  RUBYLIB="/work/scenario/stubs:/work/lib" RUBYOPT="-r/work/scenario/stubs/numeric_time" \
    ruby -I/work/scenario/stubs -Ilib -Itest "$tf"
  if [ $? -ne 0 ]; then RC=1; fi
done
kill "$FWD" 2>/dev/null || true
exit "$RC"
