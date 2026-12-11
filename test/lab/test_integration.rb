# frozen_string_literal: true
# Single long-lived server, many client scenarios. Standalone minitest
# (the lab image has minitest, not megatest).
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"
require "digest/sha1"
require "socket"
require "logger"
require "json"

$PORT = begin
  probe = TCPServer.new("127.0.0.1", 0)
  p = probe.local_address.ip_port
  probe.close
  p
end
$ADDR = "127.0.0.1:#{$PORT}"

app = lambda do |env|
  input = env["rack.input"]
  sha = Digest::SHA1.new
  total = 0
  while buf = input.read(4096)
    sha.update(buf)
    total += buf.bytesize
  end
  tempfiles = Array(env["rack.tempfiles"])

  case env["PATH_INFO"]
  when "/fds"
    body = JSON.generate(
      fds: Dir.glob("/proc/self/fd/*").size,
      tempfiles_open: tempfiles.reject(&:closed?).size,
      tempfiles_total: tempfiles.size,
    )
  when "/slow-app"
    sleep env["HTTP_X_SLEEP"].to_f
    body = "done"
  else
    body = JSON.generate(
      sha1: sha.hexdigest,
      size: total,
      tempfiles_open: tempfiles.reject(&:closed?).size,
      phase_title: File.read("/proc/self/cmdline").tr("\0", " "),
    )
  end
  [200, {"content-type" => "application/json", "content-length" => body.bytesize.to_s}, [body]]
end

$SERVER = Pitchfork::HttpServer.new(app,
  listeners: [$ADDR],
  worker_processes: 4,
  timeout: 3,            # soft timeout deliberately short
  client_timeout: 1,     # inactivity timeout for stalled clients
  logger: Logger.new(File.expand_path("../integration.log", __dir__)),
)

def http_request(method, path, payload = nil, headers = {}, &block)
  sock = TCPSocket.new("127.0.0.1", $PORT)
  if payload
    sock.write("#{method} #{path} HTTP/1.1\r\nHost: x\r\nContent-Length: #{payload.bytesize}\r\n")
    headers.each { |k, v| sock.write("#{k}: #{v}\r\n") }
    sock.write("\r\n")
    block&.call(sock, payload) || sock.write(payload)
  else
    sock.write("#{method} #{path} HTTP/1.1\r\nHost: x\r\n")
    headers.each { |k, v| sock.write("#{k}: #{v}\r\n") }
    sock.write("\r\n")
  end
  response = sock.read
  sock.close
  status_line = response.lines.first
  body = response.split("\r\n\r\n", 2).last
  [status_line, body]
end

class IntegrationTest < Minitest::Test
  def self.test_order
    :sorted
  end

  def test_00_server_started
    100.times do
      begin
        TCPSocket.new("127.0.0.1", $PORT).close
        return
      rescue Errno::ECONNREFUSED
        sleep 0.05
      end
    end
    flunk "server never accepted a connection"
  end

  def test_01_fast_upload_digest
    payload = Random.new.bytes(200 * 1024)
    status, body = http_request("PUT", "/", payload)
    assert_match(/200/, status)
    data = JSON.parse(body)
    assert_equal Digest::SHA1.hexdigest(payload), data["sha1"]
    assert_equal payload.bytesize, data["size"]
  end

  def test_02_trickle_upload_keeps_digest_and_survives_app_timeout
    # Slow client: gaps under client_timeout (1s) but total wall time well
    # over the 3s soft timeout. Must still produce the correct digest and
    # leave the worker alive (no application timeout kill).
    payload = Random.new.bytes(120 * 1024)
    expected = Digest::SHA1.hexdigest(payload)
    sender = lambda do |sock, _payload|
      offset = 0
      step = 8 * 1024
      while offset < payload.bytesize
        sock.write(payload.byteslice(offset, step))
        offset += step
        sleep 0.3 # active client, under the 1s inactivity timeout
      end
    end
    status, body = http_request("PUT", "/", payload, &sender)
    assert_match(/200/, status)
    data = JSON.parse(body)
    assert_equal expected, data["sha1"]
    assert_equal payload.bytesize, data["size"]

    # Worker is still alive and serving.
    status, _ = http_request("GET", "/fds")
    assert_match(/200/, status)
  end

  def test_03_stalled_upload_gets_408_and_worker_survives
    payload = Random.new.bytes(120 * 1024)
    sock = TCPSocket.new("127.0.0.1", $PORT)
    sock.write("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: #{payload.bytesize}\r\n\r\n")
    sock.write(payload.byteslice(0, 16 * 1024))
    # Stall: no more data, exceeding client_timeout (1s).
    response = sock.read
    sock.close
    assert_match(/HTTP\/1.1 408/, response)

    # The same worker pool must still serve requests.
    3.times do
      status, body = http_request("GET", "/fds")
      assert_match(/200/, status)
      parsed = JSON.parse(body)
      assert_equal 0, parsed["tempfiles_open"], "stalled request left an open tempfile"
    end
  end

  def test_04_temp_descriptors_released_after_uploads
    _, before = http_request("GET", "/fds")
    before_count = JSON.parse(before)["fds"]
    10.times do
      payload = Random.new.bytes(200 * 1024) # > 112k, forces a TmpIO file
      http_request("PUT", "/", payload)
    end
    _, after = http_request("GET", "/fds")
    after_count = JSON.parse(after)["fds"]
    assert after_count <= before_count + 2,
      "fd count grew from #{before_count} to #{after_count} after 10 large uploads"
  end

  def test_05_phase_titles_are_distinguishable
    # Hold a request in the reading phase and sample the worker's title.
    holder = TCPSocket.new("127.0.0.1", $PORT)
    holder.write("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\n\r\n")
    holder.write("x" * 64)
    sleep 0.4 # sample inside the 1s client_timeout window while it blocks
    titles = Dir.glob("/proc/[0-9]*/cmdline").map do |path|
      (File.read(path).tr("\0", " ") rescue "")
    end.grep(/phase=/)
    holder.close

    assert titles.any? { |t| t.include?("phase=reading") },
      "expected a worker titled phase=reading, got: #{titles.inspect}"
    assert titles.any? { |t| t.include?("waiting for client data") }
  end

  def test_06_mixed_load_16_fast_16_slow_all_correct
    fast = Array.new(16) { Random.new.bytes(64 * 1024) }
    slow = Array.new(16) { Random.new.bytes(96 * 1024) }
    threads = []
    results = Queue.new
    fast.each do |payload|
      threads << Thread.new do
        status, body = http_request("PUT", "/", payload)
        results << [:fast, payload, status, JSON.parse(body)]
      end
    end
    slow.each do |payload|
      threads << Thread.new do
        sender = lambda do |sock, _p|
          offset = 0
          while offset < payload.bytesize
            sock.write(payload.byteslice(offset, 4096))
            offset += 4096
            sleep 0.05
          end
        end
        status, body = http_request("PUT", "/", payload, &sender)
        results << [:slow, payload, status, JSON.parse(body)]
      end
    end
    threads.each(&:join)
    failures = []
    32.times do
      kind, payload, status, data = results.pop
      failures << "#{kind} status #{status}" unless status =~ /200/
      failures << "#{kind} digest mismatch" unless data["sha1"] == Digest::SHA1.hexdigest(payload)
    end
    assert_empty failures, failures.join("; ")
  end
end

$SERVER.start
# Block until the server accepts, before any test runs.
100.times do
  begin
    TCPSocket.new("127.0.0.1", $PORT).close
    break
  rescue Errno::ECONNREFUSED
    sleep 0.05
  end
end

Minitest.after_run do
  $SERVER.stop(false)
end
