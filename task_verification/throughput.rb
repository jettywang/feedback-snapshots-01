# frozen_string_literal: true
# Small-legal-object throughput for the B30 header+item contract.
# Emits one JSON line per run: {"variant":..., "workload":..., "iters":..., "seconds":..., "ops_per_sec":...}
# The bundle variant is selected by the caller via -I load path (see bench_ab.sh).
require 'msgpack'
require 'json'

variant = ENV['MP_VARIANT'] || 'unknown'
round = ENV['MP_ROUND'] || '0'

SMALL_MAP = { 'body' => 'abc', 'fields' => [1, 2] }.freeze
NESTED = [[1, 2, 3], { 'a' => [4, 5], 'b' => 'x' }, 'ledger'].freeze

def header_items_map(data)
  u = MessagePack::Unpacker.new
  u.feed(data)
  n = u.read_map_header
  n.times { k = u.read; v = u.read }
end

def header_items_array(data)
  u = MessagePack::Unpacker.new
  u.feed(data)
  n = u.read_array_header
  n.times { u.read }
end

WORKLOADS = {
  'small_map_header_items' => [MessagePack.pack(SMALL_MAP), ->(d) { header_items_map(d) }],
  'nested_array_header_items' => [MessagePack.pack(NESTED), ->(d) { header_items_array(d) }],
  'small_map_whole_unpack' => [MessagePack.pack(SMALL_MAP), ->(d) { MessagePack.unpack(d) }],
}

iters = (ENV['MP_ITERS'] || '200000').to_i
warmup = (ENV['MP_WARMUP'] || '20000').to_i

WORKLOADS.each do |name, (data, block)|
  warmup.times { block.call(data) }
  GC.start
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  iters.times { block.call(data) }
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  ops = iters / elapsed
  puts JSON.generate(variant: variant, round: round, workload: name,
                     iters: iters, seconds: elapsed.round(4),
                     ops_per_sec: ops.round(0))
  $stdout.flush
end
