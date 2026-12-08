# Drives the Puma control port at a fixed rate, logging each call's
# wall-clock latency so control-side queueing is visible.
# Usage: ruby inspector.rb <duration_s> <label> <rps> <endpoint> [parallel]
require 'net/http'
require 'json'

duration, label, rps, endpoint = ARGV[0].to_f, ARGV[1], ARGV[2].to_f, ARGV[3]
parallel = (ARGV[4] || '1').to_i
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
log = File.open("diag/#{label}.ctl.log", 'w')
log.sync = true
deadline = t0 + duration
interval = 1.0 / rps

def fire(endpoint)
  http = Net::HTTP.new('127.0.0.1', 9293)
  http.open_timeout = 3; http.read_timeout = 10
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  begin
    resp = http.get(endpoint)
    d = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    [resp.code, d, resp.body.bytesize]
  rescue => e
    d = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    ["ERR:#{e.class}", d, 0]
  ensure
    http.finish rescue nil
  end
end

i = 0
next_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
  fire_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  if parallel > 1
    threads = parallel.times.map do
      Thread.new { fire(endpoint) }
    end
    threads.each { |th| r = th.value; log.puts "#{(fire_at-t0).round(4)} parallel #{r[0]} #{(r[1]*1000).round(2)}ms bytes=#{r[2]}" }
  else
    r = fire(endpoint)
    log.puts "#{(fire_at-t0).round(4)} single #{r[0]} #{(r[1]*1000).round(2)}ms bytes=#{r[2]}"
  end
  i += 1
  next_at += interval
  sleep_for = next_at - Process.clock_gettime(Process::CLOCK_MONOTONIC)
  sleep(sleep_for) if sleep_for > 0
end
log.close
