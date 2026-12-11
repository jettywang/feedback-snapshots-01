# frozen_string_literal: true
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"
require "digest/sha1"
require "socket"
require "logger"
require "tempfile"

class E2EBasicTest < Minitest::Test
  def free_port
    probe = TCPServer.new("127.0.0.1", 0)
    port = probe.local_address.ip_port
    probe.close
    port
  end

  def make_server(app, opts = {})
    port = free_port
    @addr = "127.0.0.1:#{port}"
    logger = Logger.new(STDERR)
    @server = Pitchfork::HttpServer.new(app, {
      listeners: [@addr],
      worker_processes: 2,
      timeout: 8,
      client_timeout: 1,
      logger: logger,
    }.merge(opts))
    @server.start
    # wait for the port to accept
    100.times do
      begin
        TCPSocket.new("127.0.0.1", port).close
        break
      rescue Errno::ECONNREFUSED
        sleep 0.05
      end
    end
    @addr
  end

  def teardown
    @server&.stop(false)
    @log&.close
  end

  def test_basic_get
    make_server(lambda { |_env| [200, {"content-type" => "text/plain", "content-length" => "5"}, ["hello"]] })
    sock = TCPSocket.new("127.0.0.1", @addr.split(":").last)
    sock.write("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    response = sock.read
    assert_match(/HTTP\/1.1 200/, response)
    assert_match(/hello/, response)
    sock.close
  end

  def test_fast_upload_digest_matches
    app = lambda do |env|
      sha = Digest::SHA1.new
      input = env["rack.input"]
      while buf = input.read(4096)
        sha.update(buf)
      end
      body = sha.hexdigest
      [200, {"content-type" => "text/plain", "content-length" => body.bytesize.to_s}, [body]]
    end
    make_server(app)
    payload = Random.new.bytes(256 * 1024)
    expected = Digest::SHA1.hexdigest(payload)
    sock = TCPSocket.new("127.0.0.1", @addr.split(":").last)
    sock.write("PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: #{payload.bytesize}\r\n\r\n")
    sock.write(payload)
    response = sock.read
    assert_includes response, expected
    sock.close
  end
end
