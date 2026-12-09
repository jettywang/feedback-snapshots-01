# frozen_string_literal: true
# Healthy-record throughput for the B08 key-handling patch.
# Benchmarks fixed common non-ASCII keys (the same key set as acceptance.rb)
# through the streaming Unpacker#each path and the one-shot MessagePack.unpack
# path. Bundle selection is external: the bundle at lib/msgpack/msgpack.bundle
# is what `require "msgpack/msgpack"` loads under bash .feedback/ruby-env.sh.
require 'json'
require 'msgpack'

MESSAGES = Integer(ENV['MESSAGES'] || 100_000)
ROUNDS = Integer(ENV['ROUNDS'] || 7)
LABEL = ENV['LABEL'] || 'current'

KEYS = ['clé', '日本語キー', 'données', 'ångström', 'ключ'].freeze
def record(i)
  h = {}
  KEYS.each_with_index { |k, j| h[k] = i * 10 + j }
  h['ascii_key'] = [i, "value_#{i % 16}"]
  h
end

one = MessagePack.pack(record(0))
stream = Array.new(MESSAGES) { |i| MessagePack.pack(record(i % 256)) }.join.b

def bench(label, rounds, stream, messages)
  # warmup + correctness
  count = 0
  u = MessagePack::Unpacker.new(symbolize_keys: true)
  u.feed(stream)
  u.each { |_| count += 1 }
  raise "warmup count #{count} != #{messages}" unless count == messages

  samples = []
  rounds.times do
    u = MessagePack::Unpacker.new(symbolize_keys: true)
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    n = 0
    u.feed(stream)
    u.each { |_| n += 1 }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    raise "count mismatch #{n}" unless n == messages
    samples << elapsed
  end
  sorted = samples.sort
  median = sorted[sorted.size / 2]
  best = samples.min
  {
    label: label,
    path: 'Unpacker#each(symbolize_keys, non-ascii keys)',
    messages: messages,
    stream_bytes: stream.bytesize,
    rounds: rounds,
    median_seconds: median.round(4),
    best_seconds: best.round(4),
    median_rec_per_sec: (MESSAGES / median).round,
    best_rec_per_sec: (MESSAGES / best).round,
    median_mib_per_sec: ((stream.bytesize / (1024.0 * 1024.0)) / median).round(2),
  }
end

def bench_oneshot(rounds)
  samples = []
  per = 20_000
  payloads = Array.new(per) { |i| MessagePack.pack(record(i % 256)) }
  rounds.times do
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    per.times { |i| MessagePack.unpack(payloads[i], symbolize_keys: true) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    samples << elapsed
  end
  median = samples.sort[samples.size / 2]
  {
    label: LABEL,
    path: 'MessagePack.unpack(symbolize_keys, non-ascii keys)',
    messages: per,
    rounds: rounds,
    median_seconds: median.round(4),
    median_rec_per_sec: (per / median).round,
  }
end

puts JSON.generate(
  label: LABEL,
  ruby: RUBY_VERSION,
  msgpack: MessagePack::VERSION,
  bundle: $LOADED_FEATURES.grep(/msgpack\/msgpack\.bundle/).first,
  streaming: bench(LABEL, ROUNDS, stream, MESSAGES),
  oneshot: bench_oneshot(ROUNDS),
)
