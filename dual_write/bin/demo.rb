#!/usr/bin/env ruby
# frozen_string_literal: true

# One-process end-to-end demonstration: reset schema, dual-write batches on
# both shards (including the late-retry race), reconcile, and deliver.
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "securerandom"
require "dual_write"

DualWrite::Schema.drop_all!
DualWrite::Schema.create_all

writer = DualWrite::ShardWriter.new
reconciler = DualWrite::Reconciler.new
sink = DualWrite::RecordingSink.new
dispatcher = DualWrite::Dispatcher.new(sink)

batch_ids = []
3.times do |i|
  batch_id = SecureRandom.uuid
  batch_ids << batch_id
  keys = Array.new(4) { |j| "b#{i}-m#{j}" }
  writer.create_batch(batch_id, keys.map { |k| { member_key: k } })

  keys.each_with_index do |key, j|
    home = writer.home_shard(key)
    if j == 1
      # First attempt fails with a retry queued (member held open), then the
      # retried success arrives. The reconciler keeps the success (attempt 2).
      writer.record_retry_scheduled(batch_id, key, home, 1, "transient")
      sleep 0.05
      writer.record_terminal(batch_id, key, home, 2, "success")
    else
      writer.record_terminal(batch_id, key, home, 1, j == 2 ? "failed" : "success")
    end
  end
end

puts "ingested=#{reconciler.drain_once}"
decided = reconciler.decide_ready_batches
puts "decided=#{decided.size} -> #{decided.inspect}"
puts "delivered=#{dispatcher.deliver_once}"

# Idempotency: a second deliver pass and re-decision must not duplicate.
puts "second deliver pass=#{dispatcher.deliver_once}"
puts "re-decide count=#{reconciler.decide_ready_batches.size}"

puts "\nCustomer received:"
sink.received.each do |r|
  statuses = r[:payload]["members"].map { |m| "#{m["member_key"]}:#{m["status"]}(a#{m["attempt"]})" }
  puts "  #{r[:outcome]} batch=#{r[:batch_id][0,8]} key=#{r[:idempotency_key][0,24]} members=#{statuses.join(", ")}"
end

writer.close
reconciler.close
dispatcher.close
