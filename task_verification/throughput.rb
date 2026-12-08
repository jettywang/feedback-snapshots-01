# frozen_string_literal: true
# Healthy-sample throughput for the recursive-boundary patch.
# Benchmarks two healthy workloads through the streaming Unpacker#each path:
#   recursive: concatenated depth-2 recursive Box envelopes (boundary active)
#   plain:     concatenated ordinary MessagePack maps (boundary checks idle)
# Prints one JSON object to stdout. Bundle selection is external (the bundle at
# lib/msgpack/msgpack.bundle is what `require "msgpack/msgpack"` loads under
# `bash .feedback/ruby-env.sh`).
require "json"
require "msgpack"

MESSAGES = Integer(ENV["MESSAGES"] || 100_000)
ROUNDS = Integer(ENV["ROUNDS"] || 11)

TYPE = 0x40
class Box
  attr_reader :value
  def initialize(value); @value = value; end
end

factory = MessagePack::Factory.new
factory.register_type(
  TYPE, Box,
  packer: ->(box, pk) { pk.write(box.value) },
  unpacker: ->(u) { Box.new(u.read) },
  recursive: true,
)

recursive_one = factory.dump(Box.new(Box.new([1, 2, 3])))
recursive_stream = recursive_one * MESSAGES

plain_one = MessagePack.pack({ "i" => 1, "name" => "0123456789abcdef", "arr" => [1, 2, 3] })
plain_stream = plain_one * MESSAGES

def decode_all(factory_or_nil, stream, recursive:)
  count = 0
  unpacker = recursive ? factory_or_nil.unpacker : MessagePack::Unpacker.new
  unpacker.feed(stream)
  unpacker.each { |_obj| count += 1 }
  count
end

def benchmark(label, factory, stream, messages, recursive)
  raise "#{label} warmup mismatch" unless decode_all(factory, stream, recursive: recursive) == messages

  samples = []
  ROUNDS.times do
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    count = decode_all(factory, stream, recursive: recursive)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    raise "#{label} count mismatch #{count}" unless count == messages

    samples << { seconds: elapsed, msg_per_sec: messages / elapsed, mb_per_sec: (stream.bytesize / (1024.0 * 1024.0)) / elapsed }
  end

  rates = samples.map { |s| s[:msg_per_sec] }.sort
  mbs = samples.map { |s| s[:mb_per_sec] }.sort
  {
    label: label,
    messages: messages,
    stream_bytes: stream.bytesize,
    rounds: ROUNDS,
    best_msg_per_sec: samples.map { |s| s[:msg_per_sec] }.max,
    median_msg_per_sec: rates[rates.size / 2],
    median_mb_per_sec: mbs[mbs.size / 2],
    min_seconds: samples.map { |s| s[:seconds] }.min,
  }
end

puts JSON.generate(
  label: ENV["LABEL"] || "current",
  ruby: RUBY_VERSION,
  msgpack_version: MessagePack::VERSION,
  recursive: benchmark("recursive", factory, recursive_stream, MESSAGES, true),
  plain: benchmark("plain", nil, plain_stream, MESSAGES, false),
)
