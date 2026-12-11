# frozen_string_literal: false

require_relative '../lib/helper'
require 'drb/drb'
require 'socket'

# Regression coverage for bounded reverse-callback IO and session/pool
# lifecycle recovery after a stalled or cancelled bidirectional call.
class TestDRBCallbackRecovery < Test::Unit::TestCase
  class PingService
    def ping
      "pong"
    end
  end

  def test_io_timeout_resolution
    assert_equal(0.5, DRb::DRbTCPSocket.io_timeout(timeout: 0.5))
    assert_equal(2.0, DRb::DRbTCPSocket.io_timeout(io_timeout: 2))
    assert_equal(1.0, DRb::DRbTCPSocket.io_timeout(timeout: 1, io_timeout: 2))
    assert_equal(0.75, DRb::DRbTCPSocket.io_timeout(read_timeout: 0.75))
    assert_equal(0.25, DRb::DRbTCPSocket.io_timeout(write_timeout: 0.25))
    assert_equal(1.5, DRb::DRbTCPSocket.io_timeout(timeout: 1.5, read_timeout: 9))
    assert_nil(DRb::DRbTCPSocket.io_timeout({}))
    assert_nil(DRb::DRbTCPSocket.io_timeout(timeout: 0))
    assert_nil(DRb::DRbTCPSocket.io_timeout(timeout: -1))
    assert_nil(DRb::DRbTCPSocket.io_timeout(timeout: "not-a-number"))
  ensure
    ENV.delete("DRB_IO_TIMEOUT")
  end

  def test_io_timeout_env_is_operational_default
    ENV["DRB_IO_TIMEOUT"] = "0.25"
    assert_equal(0.25, DRb::DRbTCPSocket.io_timeout({}))
    # An explicit configuration value wins over the environment default.
    assert_equal(1.0, DRb::DRbTCPSocket.io_timeout(timeout: 1.0))
  ensure
    ENV.delete("DRB_IO_TIMEOUT")
  end

  def test_stalled_reply_is_bounded_by_io_timeout
    omit "IO#timeout= is unavailable on this Ruby" unless IO.public_instance_methods.include?(:timeout=)

    listener = TCPServer.new("127.0.0.1", 0)
    port = listener.addr[1]
    peer = Thread.new do
      client = listener.accept
      sleep 5
    ensure
      client.close rescue nil
    end

    socket = TCPSocket.new("127.0.0.1", port)
    protocol = DRb::DRbTCPSocket.new("druby://127.0.0.1:#{port}", socket, { timeout: 0.2 })
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raise(DRb::DRbConnError) { protocol.recv_reply }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    assert_operator(elapsed, :<, 3.0, "stalled reply was not bounded (took #{elapsed.round(2)}s)")
    assert_match(/timed out|timeout/i, error.message)
  ensure
    protocol&.close rescue nil
    listener&.close rescue nil
    peer&.kill
    peer&.join(2)
  end

  def test_server_session_registry_drains_after_client_close
    server = DRb::DRbServer.new("druby://127.0.0.1:0", PingService.new, {})
    uri = server.uri
    host, port = uri.sub("druby://", "").split(":")
    message = DRb::DRbMessage.new(DRb::DRbServer.make_config)
    stub = DRbObject.new_with_uri(uri)

    socket = TCPSocket.new(host, port.to_i)
    begin
      message.send_request(socket, stub, :ping, [], nil)
      succ, result = message.recv_reply(socket)
      assert_true(succ)
      assert_equal("pong", result)
      assert_equal(1, wait_for { server.session_count })
    ensure
      socket.close rescue nil
    end

    # The client closed its connection; the server handler must reap the
    # session and remove it from the registry.
    assert_true(wait_for(5) { server.session_count == 0 })
  ensure
    server&.stop_service
    DRb::DRbConn.stop_pool
  end

  def test_concurrent_calls_share_pool_without_lost_connections
    server = DRb::DRbServer.new("druby://127.0.0.1:0", PingService.new, {})
    uri = server.uri
    stub = DRbObject.new_with_uri(uri)
    errors = []
    errors_mutex = Mutex.new

    threads = 16.times.map do |worker|
      Thread.new do
        begin
          25.times do
            DRb::DRbConn.open(uri) do |conn|
              succ, result = conn.send_message(stub, :ping, [], nil)
              raise "call failed: #{succ} #{result.inspect}" unless succ && result == "pong"
              [succ, result]
            end
          end
        rescue => e
          errors_mutex.synchronize { errors << e }
        end
      end
    end
    threads.each(&:join)
    assert(errors.empty?, errors.map { |e| "#{e.class}: #{e.message}" }.join("\n"))
    DRb::DRbConn.stop_pool
    assert_true(wait_for(5) { server.session_count == 0 })
  ensure
    server&.stop_service
    DRb::DRbConn.stop_pool
  end

  private

  def wait_for(timeout = 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      value = yield
      return value if value
      raise "condition not met within #{timeout}s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.02
    end
  end
end
