# frozen_string_literal: true

# Steady-state integration: a coordinator worker reconciles and delivers while
# an independent writer keeps committing new batches on both shards, including
# the failure-then-late-retry race. At the end every batch must have delivered
# exactly once and the callback detail must match each member's final truth.
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "securerandom"
require "dual_write"

$stdout.sync = true
t_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
def stamp(t_start, msg)
  puts "[#{(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t_start).round(2)}s] #{msg}"
end

stamp(t_start, "schema reset")
DualWrite::Schema.drop_all!
DualWrite::Schema.create_all
stamp(t_start, "schema ready")

writer = DualWrite::ShardWriter.new
reconciler = DualWrite::Reconciler.new
sink = DualWrite::RecordingSink.new
dispatcher = DualWrite::Dispatcher.new(sink)

BATCH_COUNT = 6
MEMBERS_PER_BATCH = 6
expected_outcomes = {}
stop = false

# Coordinator worker: the same loop the long-running process executes.
worker = Thread.new do
  until stop
    reconciler.run_once
    dispatcher.deliver_once
    sleep 0.02
  end
  reconciler.run_once
  dispatcher.deliver_once
end

# Independent write container: keeps committing batches while the worker runs.
BATCH_COUNT.times do |i|
  b = SecureRandom.uuid
  keys = Array.new(MEMBERS_PER_BATCH) { |j| "b#{i}-m#{j}" }
  writer.create_batch(b, keys.map { |k| { member_key: k } })
  keys.each_with_index do |key, j|
    home = writer.home_shard(key)
    if j == 1
      # Failure receipt first, retry held open, then a late success.
      writer.record_retry_scheduled(b, key, home, 1, "transient-#{i}")
      sleep 0.03
      writer.record_terminal(b, key, home, 2, "success")
    elsif j == 4
      writer.record_terminal(b, key, home, 1, "failed", "permanent-#{i}")
    else
      writer.record_terminal(b, key, home, 1, "success")
    end
  end
  expected_outcomes[b] = {
    failed_keys: [keys[4]],
    retried_key: keys[1],
    all_keys: keys,
  }
  sleep 0.01
end
stamp(t_start, "writes done (#{BATCH_COUNT} batches)")

writer.flush_mirror
stamp(t_start, "mirror flushed")

# Give the worker time to drain the tail, then stop it.
deadline = Time.now + 6
loop do
  reconciler.run_once
  dispatcher.deliver_once
  break if sink.received.size == BATCH_COUNT || Time.now > deadline
  sleep 0.05
end
stamp(t_start, "drained, received=#{sink.received.size}")
stop = true
worker.join
stamp(t_start, "worker joined")

failures = []
if sink.received.size != BATCH_COUNT
  failures << "delivered #{sink.received.size} callbacks, expected #{BATCH_COUNT}"
end

# Exactly one callback per batch id.
per_batch = sink.received.group_by { |r| r[:batch_id] }
per_batch.each do |bid, rows|
  failures << "batch #{bid} delivered #{rows.size} times" if rows.size != 1
end

# Member detail matches the final reconciled truth for every batch.
expected_outcomes.each do |bid, exp|
  row = per_batch[bid]&.first
  if row.nil?
    failures << "batch #{bid} never delivered"
    next
  end
  members = row[:payload]["members"]
  got_keys = members.map { |m| m["member_key"] }.sort
  failures << "batch #{bid} member set mismatch" unless got_keys == exp[:all_keys].sort

  retried = members.find { |m| m["member_key"] == exp[:retried_key] }
  unless retried && retried["status"] == "success" && retried["attempt"] == 2
    failures << "batch #{bid} late retry not resolved to success: #{retried.inspect}"
  end

  exp[:failed_keys].each do |fk|
    m = members.find { |x| x["member_key"] == fk }
    failures << "batch #{bid} expected #{fk} failed" unless m && m["status"] == "failed"
  end

  failures << "batch #{bid} outcome should be failure" unless row[:outcome] == "failure"
end

# Idempotency: run another full reconcile + deliver cycle; counts must not move.
before = sink.received.size
reconciler.run_once
dispatcher.deliver_once
failures << "extra callback after settle (#{before}->#{sink.received.size})" unless sink.received.size == before

stamp(t_start, "closing writer")
writer.close
stamp(t_start, "writer closed")
reconciler.close
dispatcher.close
stamp(t_start, "all closed")

if failures.empty?
  puts "CONTINUOUS-LOAD OK: #{BATCH_COUNT} batches, each delivered exactly once"
  puts "  callbacks=#{sink.received.size} distinct_batches=#{per_batch.size} all detail consistent"
  exit 0
else
  puts "CONTINUOUS-LOAD FAILED:"
  failures.each { |f| puts "  - #{f}" }
  exit 1
end
