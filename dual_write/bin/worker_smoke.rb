# frozen_string_literal: true
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "securerandom"
require "dual_write"
require_relative "../lib/worker"

DualWrite::Schema.drop_all!
DualWrite::Schema.create_all
sink = DualWrite::RecordingSink.new
worker = DualWrite::Worker.new(sink: sink, poll_interval: 0.05)
thread = Thread.new { worker.run }

writer = DualWrite::ShardWriter.new
3.times do |i|
  b = SecureRandom.uuid
  keys = Array.new(4) { |j| "w#{i}-m#{j}" }
  writer.create_batch(b, keys.map { |k| { member_key: k } })
  keys.each_with_index do |key, j|
    home = writer.home_shard(key)
    if j == 1
      writer.record_retry_scheduled(b, key, home, 1, "boom")
      sleep 0.02
      writer.record_terminal(b, key, home, 2, "success")
    else
      writer.record_terminal(b, key, home, 1, "success")
    end
  end
end
writer.flush_mirror

deadline = Time.now + 8
sleep 0.1 while sink.received.size < 3 && Time.now < deadline
worker.stop
handles = thread.value
handles[:reconciler].close
handles[:dispatcher].close
writer.close

abort("expected 3 callbacks, got #{sink.received.size}") unless sink.received.size == 3
distinct = sink.received.map { |r| r[:idempotency_key] }.uniq.size
abort("idempotency keys not unique: #{distinct}") unless distinct == 3
puts "WORKER SMOKE OK: processed #{sink.received.size} batches, each once"
