# Continuous business-traffic generator against the Puma app port.
# Usage: ruby loadgen.rb <duration_s> <label> <concurrency> [stream_seconds]
require 'net/http'
require 'json'

duration, label, conc = ARGV[0].to_f, ARGV[1], ARGV[2].to_i
stream_secs = (ARGV[3] || 0).to_f
HOST, PORT = '127.0.0.1', 9292
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
def now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end

results = Queue.new
workers = conc.times.map do
  Thread.new do
    http = Net::HTTP.new(HOST, PORT)
    http.open_timeout = 2; http.read_timeout = 5
    http.start
    while now - t0 < duration
      req_start = now
      begin
        resp = http.get('/fast')
        raise "status=#{resp.code}" unless resp.code == '200'
        results << [req_start - t0, now - req_start, nil]
      rescue => e
        results << [req_start - t0, now - req_start, e.class.name.to_s]
      end
    end
    http.finish rescue nil
  end
end

stream_gaps = []
if stream_secs > 0
  streamer = Thread.new do
    http = Net::HTTP.new(HOST, PORT)
    http.read_timeout = 5
    http.start
    begin
      last = nil
      http.request_get('/stream') do |chunk|
        ts = now
        if last
          gap = ts - last
          stream_gaps << gap if gap > 0.5 # normal tick is 0.2s
        end
        last = ts
        break if ts - t0 > stream_secs
      end
    rescue => e
      stream_gaps << "ERR:#{e.class}"
    end
    http.finish rescue nil
  end
end

workers.each(&:join)
sleep 0.1
lat = []
failures = []
until results.empty?
  ts, d, err = results.pop(true)
  failures << [ts.round(3), err] if err
  lat << d
end
lat.sort!
n = lat.size
pct = lambda { |p| lat[(n * p / 100.0).floor.clamp(0, n-1)] }
summary = {
  label: label,
  requests: n,
  failures: failures.size,
  failure_detail: failures.first(10),
  rps: (n / duration).round(1),
  p50_ms: (pct.call(50) * 1000).round(2),
  p99_ms: (pct.call(99) * 1000).round(2),
  max_ms: (lat.last * 1000).round(2),
  stream_gap_count: stream_gaps.size,
  stream_gap_max_s: stream_gaps.grep(Float).max&.round(3),
  stream_errors: stream_gaps.grep(String)
}
File.binwrite("diag/#{label}.json", JSON.pretty_generate(summary))
puts JSON.generate(summary)
