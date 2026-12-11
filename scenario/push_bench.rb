# Sequential enqueue latency benchmark against one Faktory broker.
# Usage: ruby push_bench.rb LABEL HOST SAMPLES [QUEUE]
require "json"
require "securerandom"
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__)) unless $LOAD_PATH.include?(File.expand_path("../lib", __dir__))
require "faktory"

label = ARGV[0] || "run"
host = ARGV[1] || ENV.fetch("LAB_OLD_HOST", "127.0.0.1")
samples = (ARGV[2] || "500").to_i
queue = ARGV[3] || "bench"
port = ENV["LAB_OLD_PORT"] || "7419"

client = Faktory::Client.new(url: "tcp://#{host}:#{port}", timeout: 10)
5.times do |i|
  client.push("jid" => SecureRandom.hex(12), "jobtype" => "BenchJob", "queue" => queue,
              "args" => [{ "i" => i }], "retry" => 0)
end

latencies = []
errors = 0
samples.times do |i|
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  begin
    client.push("jid" => SecureRandom.hex(12), "jobtype" => "BenchJob", "queue" => queue,
                "args" => [{ "i" => i }], "retry" => 0)
  rescue StandardError
    errors += 1
  end
  latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
end
client.close

sorted = latencies.sort
p50 = sorted[(samples * 0.50).ceil - 1]
p95 = sorted[(samples * 0.95).ceil - 1]
p99 = sorted[(samples * 0.99).ceil - 1]
puts JSON.generate(label: label, host: host, samples: samples, errors: errors,
                   p50_ms: p50.round(4), p95_ms: p95.round(4), p99_ms: p99.round(4),
                   max_ms: sorted.last.round(4))
