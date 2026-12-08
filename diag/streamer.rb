# Raw-socket streaming client: records inter-chunk arrival gaps so any
# process-wide pause (e.g. GC) shows up as a gap in an already-open stream.
require 'socket'
require 'json'
duration = ARGV[0].to_f
label = ARGV[1]
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
sock = TCPSocket.new('127.0.0.1', 9292)
sock.write("GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
gaps, last, ticks, errors = [], nil, 0, []
begin
  while (elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) < duration
    ready, = IO.select([sock], nil, nil, 6)
    raise 'read timeout (6s stall)' if ready.nil?
    chunk = sock.read_nonblock(4096)
    ts = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    gaps << (ts - last) if last && (ts - last) > (ARGV[2] ? ARGV[2].to_f : 0.5)
    last = ts
    ticks += chunk.lines.count
  end
rescue EOFError, Errno::ECONNRESET, IOError => e
  errors << "#{e.class}:#{e.message}"
rescue => e
  errors << "#{e.class}:#{e.message}"
end
sock.close rescue nil
summary = { label: label, ticks: ticks, gap_count: gaps.size,
            gap_max_s: gaps.max&.round(3), gaps_s: gaps.map { |g| g.round(3) },
            errors: errors }
File.binwrite("diag/#{label}.stream.json", JSON.pretty_generate(summary))
puts JSON.generate(summary)
