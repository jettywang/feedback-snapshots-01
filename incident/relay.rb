# Bridge relay: old broker bridge.staging -> new broker devices.events
#
# Modes:
#   passthrough  the broken v1: republishes preserving the old routing key
#   translate    the fix: translates old-convention keys to the new
#                convention, parks untranslatable keys on the old broker,
#                dedupes by stable message id across restarts, and only acks
#                after the target side confirms the publish
#
# Throughput: translate mode pipelines in batches (prefetch ahead, one
# confirm wait per batch) so a slow confirm RTT cannot backlog the bridge
#
# Exactly-once boundary: dedupe records are written after the batch confirm
# and before the source ack, so a crash can only duplicate within a
# sub-millisecond window; consumers must still be idempotent on message id

require_relative "topology"
require "digest"
require "set"

$stdout.sync = true

mode = ARGV.fetch(0)
unless %w[passthrough translate].include?(mode)
  warn "usage: ruby incident/relay.rb <passthrough|translate>"
  exit 1
end

BATCH_SIZE = 50
BATCH_FLUSH_S = 0.02

DEDUPE_PATH = File.join(__dir__, "var", "relay-dedupe.log")

dedupe = Set.new
dedupe_file = nil
if mode == "translate"
  dedupe.merge(File.readlines(DEDUPE_PATH, chomp: true)) if File.exist?(DEDUPE_PATH)
  dedupe_file = File.open(DEDUPE_PATH, "a")
  dedupe_file.sync = true
end

old_conn = Topology.connection("old")
sub_ch = old_conn.create_channel
sub_ch.prefetch(mode == "translate" ? BATCH_SIZE * 2 : 10)
park_ch = old_conn.create_channel
park_ch.confirm_select if mode == "translate"

new_conn = Topology.connection("new")
pub_ch = new_conn.create_channel
pub_ch.confirm_select if mode == "translate"
target = pub_ch.topic(Topology::EXCHANGE, durable: true)

running = true
trap(:TERM) { running = false }
trap(:INT) { running = false }

def stable_id(props, payload)
  props.message_id || "sha256:#{Digest::SHA256.hexdigest(payload)}"
end

def publish_properties(props, id, extra_headers = {})
  timestamp = props.timestamp
  {
    persistent: true,
    message_id: id,
    content_type: props.content_type,
    timestamp: timestamp.is_a?(Time) ? timestamp.to_i : timestamp,
    headers: (props.headers || {}).merge(extra_headers),
  }
end

queue = sub_ch.queue(Topology::STAGING_QUEUE, durable: true)

if mode == "passthrough"
  queue.subscribe(manual_ack: true, block: false) do |info, props, payload|
    id = stable_id(props, payload)
    target.publish(payload, routing_key: info.routing_key,
                            **publish_properties(props, id))
    sub_ch.ack(info.delivery_tag)
    puts "passed #{id} key=#{info.routing_key}"
  end
  sleep 0.1 while running
else
  inbox = Queue.new
  queue.subscribe(manual_ack: true, block: false) do |info, props, payload|
    inbox << [info, props, payload]
  end

  take_batch = lambda do
    batch = []
    while running && batch.empty?
      begin
        batch << inbox.pop(true)
      rescue ThreadError
        sleep 0.05
      end
    end
    next nil if batch.empty?

    deadline = Time.now + BATCH_FLUSH_S
    while batch.size < BATCH_SIZE && Time.now < deadline
      begin
        batch << inbox.pop(true)
      rescue ThreadError
        sleep 0.002
      end
    end
    batch
  end

  process = lambda do |batch|
    relayed = []
    batch.each do |info, props, payload|
      id = stable_id(props, payload)
      if dedupe.include?(id)
        puts "dup-skipped #{id}"
        next
      end
      key = Topology.translate(info.routing_key)
      if key.nil?
        park_ch.default_exchange.publish(payload, routing_key: Topology::PARKED_QUEUE,
                                         **publish_properties(props, id, "x-original-routing-key" => info.routing_key))
        relayed << id
        puts "parked #{id} key=#{info.routing_key}"
      else
        target.publish(payload, routing_key: key,
                                **publish_properties(props, id, "x-original-routing-key" => info.routing_key))
        relayed << id
        puts "relayed #{id} #{info.routing_key} -> #{key}"
      end
    end
    last_tag = batch.last[0].delivery_tag
    if pub_ch.wait_for_confirms && park_ch.wait_for_confirms
      relayed.each do |id|
        dedupe << id
        dedupe_file.puts(id)
      end
      sub_ch.ack(last_tag, true)
    else
      sub_ch.nack(last_tag, true, true)
      sleep 0.2
    end
  end

  begin
    while (batch = take_batch.call)
      process.call(batch)
    end
  rescue StandardError => e
    warn "relay error: #{e.class}: #{e.message}"
  end
  process.call([inbox.pop(true)]) until inbox.empty? # drain on shutdown
end

sleep 1 # let an in-flight delivery finish
[old_conn, new_conn].each do |conn|
  begin
    conn.close
  rescue StandardError
    nil
  end
end
puts "relay (#{mode}) stopped"
