#!/bin/bash
set -u
cd /work
python3 scenario/stub/tcp_relay.py &
RELAY_PID=$!
sleep 1.5
export RUBYLIB=/work/scenario/stub:/work/lib
export GEM_HOME=/opt/feedback-gems
export GEM_PATH=/opt/feedback-gems
ruby -Ilib -Itest -e 'require "minitest/autorun"; Dir.glob("test/*_test.rb").sort.each { |f| require File.expand_path(f) }'
RC=$?
kill $RELAY_PID 2>/dev/null || true
exit $RC
