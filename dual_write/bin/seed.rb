#!/usr/bin/env ruby
# frozen_string_literal: true

# Continuously commits new batches on both shards, including the late-retry
# race from the incident: a member fails first on its home shard, then a
# retried success arrives after the failure receipt.
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "securerandom"
require "dual_write"

writer = DualWrite::ShardWriter.new
count = (ARGV[0] || 5).to_i

count.times do |i|
  batch_id = SecureRandom.uuid
  keys = Array.new(4) { |j| "batch#{i}-member#{j}" }
  writer.create_batch(batch_id, keys.map { |k| { member_key: k } })

  keys.each_with_index do |key, j|
    home = writer.home_shard(key)
    if j == 1
      # First attempt fails with a retry queued (member held open), then the
      # retried success arrives. The reconciler keeps the higher-attempt result.
      writer.record_retry_scheduled(batch_id, key, home, 1, "transient error")
      sleep 0.05
      writer.record_terminal(batch_id, key, home, 2, "success")
    else
      writer.record_terminal(batch_id, key, home, 1, "success")
    end
  end
  puts "committed batch #{batch_id} (#{keys.size} members)"
end
writer.close
