# frozen_string_literal: true
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"
require "digest/sha1"
require "socket"
require "logger"
require "json"
require "timeout"

PORT = begin
  probe = TCPServer.new("127.0.0.1", 0); p = probe.local_address.ip_port; probe.close; p
end
LOG = File.expand_path("../edge.log", __dir__)
File.write(LOG, "")

app = lambda do |env|
  case env["PATH_INFO"]
  when "/hang"
    sleep 10 # exceeds the 3s soft timeout: the worker must still be killed
    [200, {}, ["never"]]
  else
    input = env["rack.input"]
    sha = Digest::SHA1.new
    total = 0
    while buf = input.read(4096)
      sha.update(buf); total += buf.bytesize
    end
    body = JSON.generate(sha1: sha.hexdigest, size: total)
    [200, {"content-type" => "application/json", "content-length" => body.bytesize.to_s}, [body]]
  end
end

$SERVER = Pitchfork::HttpServer.new(app,
  listeners: ["127.0.0.1:#{PORT}"],
  worker_processes: 2,
  timeout: 3,       # soft timeout (cleanup defaults to 2 => hard 5s)
  client_timeout: 1,
  logger: Logger.new(LOG),
)
$SERVER.start
100.times do
  begin; TCPSocket.new("127.0.0.1", PORT).close; break
  rescue Errno::ECONNREFUSED; sleep 0.05; end
end

class EdgeCaseTest < Minitest::Test
  def test_chunked_slow_upload_digest
    payload = Random.new.bytes(80 * 1024)
    expected = Digest::SHA1.hexdigest(payload)
    sock = TCPSocket.new("127.0.0.1", PORT)
    sock.write("PUT / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
    offset = 0
    until offset >= payload.bytesize
      chunk = payload.byteslice(offset, 4096)
      sock.write("#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n")
      offset += 4096
      sleep 0.2 # under 1s client_timeout; 20 chunks => ~4s, over the 3s soft timeout
    end
    sock.write("0\r\n\r\n")
    response = sock.read
    sock.close
    assert_match(/200/, response)
    assert_includes response, expected
  end

  def test_application_that_hangs_is_still_killed_and_pool_recovers
    sock = TCPSocket.new("127.0.0.1", PORT)
    sock.write("GET /hang HTTP/1.1\r\nHost: x\r\n\r\n")
    sock.read rescue nil # worker exits and the connection drops
    sock.close

    # The soft timeout logs "timed out, exiting" from inside the worker.
    deadline = Time.now + 8
    logged = false
    while Time.now < deadline
      if File.read(LOG).include?("timed out, exiting")
        logged = true
        break
      end
      sleep 0.25
    end
    assert logged, "soft application timeout did not kill the hanging app"

    # The monitor respawns a worker and the pool keeps serving.
    recovered = false
    40.times do
      begin
        s = TCPSocket.new("127.0.0.1", PORT)
        s.write("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        resp = s.read
        s.close
        if resp =~ /200/
          recovered = true
          break
        end
      rescue Errno::ECONNREFUSED, Errno::ECONNRESET
        sleep 0.25
      end
    end
    assert recovered, "server did not recover after killing a hung worker"
  end
end

Minitest.after_run { $SERVER.stop(false) }
