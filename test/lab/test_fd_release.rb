# frozen_string_literal: true
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"
require "socket"
require "logger"
require "json"

PORT = begin
  probe = TCPServer.new("127.0.0.1", 0); p = probe.local_address.ip_port; probe.close; p
end

# Each request reports the worker's open fd count and open tempfiles.
app = lambda do |env|
  input = env["rack.input"]
  while (buf = input.read(4096)); end
  body = JSON.generate(
    fds: Dir.glob("/proc/self/fd/*").size,
    tempfiles: Array(env["rack.tempfiles"]).map { |t| t.closed? ? "closed" : "open" },
  )
  [200, {"content-type" => "application/json", "content-length" => body.bytesize.to_s}, [body]]
end

$SERVER = Pitchfork::HttpServer.new(app,
  listeners: ["127.0.0.1:#{PORT}"],
  worker_processes: 2,
  timeout: 5,
  client_timeout: 1,
  logger: Logger.new(IO::NULL),
)
$SERVER.start
100.times do
  begin; TCPSocket.new("127.0.0.1", PORT).close; break
  rescue Errno::ECONNREFUSED; sleep 0.05; end
end

def get_fds
  s = TCPSocket.new("127.0.0.1", PORT)
  s.write("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
  resp = s.read
  s.close
  JSON.parse(resp.split("\r\n\r\n", 2).last)
end

class FdReleaseTest < Minitest::Test
  def test_no_fd_or_tempfile_leak_under_stalls_and_uploads
    baseline = get_fds["fds"]

    20.times do
      # Stalled large upload that aborts with 408 (forces a TmpIO, then stall)
      sock = TCPSocket.new("127.0.0.1", PORT)
      sock.write("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 300000\r\n\r\n")
      sock.write("z" * (120 * 1024)) # exceeds 112k buffer => tempfile created
      sock.read rescue nil            # 408 after client_timeout
      sock.close

      # A completed large upload too.
      ok = TCPSocket.new("127.0.0.1", PORT)
      payload = "y" * (200 * 1024)
      ok.write("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: #{payload.bytesize}\r\n\r\n")
      ok.write(payload)
      ok.read
      ok.close
    end

    # Give workers a moment to settle, then sample several times.
    sleep 1
    samples = 5.times.map { get_fds }
    max_fds = samples.map { |d| d["fds"] }.max
    open_tempfiles = samples.sum { |d| d["tempfiles"].count { |state| state == "open" } }

    assert max_fds <= baseline + 3,
      "fd count leaked: baseline=#{baseline} max_after=#{max_fds}"
    assert_equal 0, open_tempfiles, "tempfiles left open: #{samples.inspect}"
  end
end

Minitest.after_run { $SERVER.stop(false) }
