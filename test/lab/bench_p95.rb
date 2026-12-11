# P95 latency of short GET requests under a mixed 16 fast + 16 slow load.
# Usage: ruby bench_p95.rb <lib_path_or_-> <label>
$LOAD_PATH.unshift(ARGV[0]) unless ARGV[0].nil? || ARGV[0] == "-"
require "pitchfork"
require "logger"
require "socket"
label = ARGV[1] || "run"

probe = TCPServer.new("127.0.0.1", 0)
PORT = probe.local_address.ip_port
probe.close

app = lambda do |env|
  if env["PATH_INFO"] == "/slow"
    input = env["rack.input"]
    while (buf = input.read(4096))
      # consume the trickling upload body
    end
    [200, {"content-length" => "2"}, ["ok"]]
  else
    [200, {"content-type" => "text/plain", "content-length" => "11"}, ["hello-world"]]
  end
end

server_options = {
  listeners: ["127.0.0.1:#{PORT}"],
  worker_processes: 4,
  timeout: 30,
  logger: Logger.new(IO::NULL),
}
server_options[:client_timeout] = 2 if Pitchfork::Configurator::DEFAULTS.key?(:client_timeout)
server = Pitchfork::HttpServer.new(app, **server_options)
server.start
100.times do
  begin
    TCPSocket.new("127.0.0.1", PORT).close
    break
  rescue Errno::ECONNREFUSED
    sleep 0.05
  end
end

def get(port)
  s = TCPSocket.new("127.0.0.1", port)
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  s.write("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
  s.read
  elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0
  s.close
  elapsed
end

slow_payload = "a" * (512 * 1024)
def slow_client(port, payload, stop)
  s = TCPSocket.new("127.0.0.1", port)
  s.write("PUT /slow HTTP/1.1\r\nHost: x\r\nContent-Length: #{payload.bytesize}\r\n\r\n")
  offset = 0
  until stop.call || offset >= payload.bytesize
    s.write(payload.byteslice(offset, 4096))
    offset += 4096
    sleep 0.02 # active slow client, under the 2s inactivity timeout
  end
  s.read
  s.close
rescue
end

stop = false
slow_threads = Array.new(16) do
  Thread.new { slow_client(PORT, slow_payload, -> { stop }) }
end
# Let slow uploads start occupying workers.
sleep 0.2

latencies = []
fast_threads = Array.new(16) do
  Thread.new do
    local = []
    40.times { local << get(PORT) }
    local
  end
end
fast_threads.each { |t| latencies.concat(t.value) }
stop = true
slow_threads.each(&:join)
server.stop(false)

latencies.sort!
p95 = latencies[(latencies.size * 0.95).floor]
mean = latencies.sum / latencies.size
puts "#{label}: n=#{latencies.size} mean=#{mean.round(2)}ms p95=#{p95.round(2)}ms max=#{latencies.last.round(2)}ms"
