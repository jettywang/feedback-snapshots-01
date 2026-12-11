# frozen_string_literal: true

require "test/unit"
require "drb/drb"

# Regression coverage for per-entry-point load-limit scoping when one Ruby
# process hosts several DRb services on different ports.
#
# DRbObject calls against a server that DRb considers local are dispatched
# in-process without touching the wire protocol.  These tests clear
# DRb.primary_server so every client call below crosses a real TCP
# connection and passes through DRbMessage's packet limit enforcement.
class TestDRbLoadLimitScoping < Test::Unit::TestCase
  def setup
    @servers = []
    @saved_primary = DRb.primary_server
    @saved_load_limit = DRb::DRbServer.class_variable_get(:@@load_limit)
    DRb.primary_server = nil
  end

  def teardown
    @servers.each { |server| server.stop_service rescue nil }
    DRb.primary_server = @saved_primary
    DRb::DRbServer.default_load_limit(@saved_load_limit)
  end

  def start_server(front, config = {})
    server = DRb::DRbServer.new("druby://127.0.0.1:0", front, config)
    @servers << server
    server
  end

  # The first registered server becomes DRb.primary_server, which makes
  # DRbObject dispatch to it in-process via DRb.here? and bypass the wire
  # limit.  Clear the primary after all servers are created so client calls
  # are enforced by the real DRbMessage path.
  def force_wire_routing
    DRb.primary_server = nil
  end

  def pop_queue_with_timeout(queue, seconds = 10)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    loop do
      begin
        return queue.pop(true)
      rescue ThreadError
        raise "timed out waiting for a queue event" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        sleep 0.01
      end
    end
  end

  class IdentityFront
    def initialize(name)
      @name = name
    end

    def echo_bytes(payload)
      { "service" => @name, "bytes" => payload.bytesize }
    end
  end

  class HeldReportFront
    def initialize(started, release)
      @started = started
      @release = release
    end

    def report_big(payload)
      @started << payload.bytesize
      @release.pop
      checksum = payload.each_byte.inject(0) { |acc, byte| (acc + byte) & 0xffffffff }
      { "service" => "report", "bytes" => payload.bytesize, "checksum" => checksum }
    end
  end

  def test_each_server_keeps_its_own_runtime_limit_scope
    report = start_server(IdentityFront.new("report"), load_limit: 16 * 1024 * 1024)
    ops = start_server(IdentityFront.new("ops"), load_limit: 4 * 1024 * 1024)
    force_wire_routing
    report_client = DRb::DRbObject.new_with_uri(report.uri)
    ops_client = DRb::DRbObject.new_with_uri(ops.uri)

    assert_equal({ "service" => "report", "bytes" => 96 }, report_client.echo_bytes("r" * 96))
    assert_equal({ "service" => "ops", "bytes" => 96 }, ops_client.echo_bytes("o" * 96))

    # Adjusting the target entry at runtime must not move the other port.
    report.load_limit = 2048
    assert_equal(2048, report.load_limit)
    assert_equal(4 * 1024 * 1024, ops.load_limit)

    assert_equal(96, report_client.echo_bytes("r" * 96)["bytes"])
    assert_equal(96, ops_client.echo_bytes("o" * 96)["bytes"])

    error = assert_raise(DRb::DRbConnError) do
      report_client.echo_bytes("z" * 8192)
    end
    assert_match(/too large packet \d+/, error.message)

    # The independent route still accepts payloads far above the target's
    # tightened rule.
    assert_equal(100_000, ops_client.echo_bytes("o" * 100_000)["bytes"])

    # Mutating the live per-instance config hash is the same scoped knob.
    report.config[:load_limit] = 4096
    assert_equal(3000, report_client.echo_bytes("r" * 3000)["bytes"])
    assert_raise(DRb::DRbConnError) { report_client.echo_bytes("z" * 8192) }
    assert_equal(4 * 1024 * 1024, ops.config[:load_limit])
  end

  def test_class_default_only_seeds_servers_created_after_change
    DRb::DRbServer.default_load_limit(64)
    live = start_server(IdentityFront.new("live"), load_limit: 8 * 1024 * 1024)
    force_wire_routing
    assert_equal(8 * 1024 * 1024, live.load_limit)

    client = DRb::DRbObject.new_with_uri(live.uri)
    assert_equal(100_000, client.echo_bytes("x" * 100_000)["bytes"])

    fresh = start_server(IdentityFront.new("fresh"))
    assert_equal(64, fresh.config[:load_limit])
  end

  def test_large_report_admitted_before_tightening_completes
    started = Queue.new
    release = Queue.new
    report = start_server(HeldReportFront.new(started, release), load_limit: 16 * 1024 * 1024)
    force_wire_routing
    client = DRb::DRbObject.new_with_uri(report.uri)

    payload = "B" * (1024 * 1024)
    caller_thread = Thread.new { client.report_big(payload) }
    assert_equal(payload.bytesize, pop_queue_with_timeout(started))

    # The report is already admitted and executing when the rule tightens.
    report.load_limit = 1024
    release << :continue

    caller_thread.join(20)
    assert caller_thread.alive? == false, "in-flight report thread did not finish"
    result = caller_thread.value
    expected_checksum = payload.each_byte.inject(0) { |acc, byte| (acc + byte) & 0xffffffff }
    assert_equal("report", result["service"])
    assert_equal(payload.bytesize, result["bytes"])
    assert_equal(expected_checksum, result["checksum"])
  end
end
