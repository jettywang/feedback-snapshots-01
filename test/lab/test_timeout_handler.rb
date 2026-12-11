# frozen_string_literal: true
require "minitest/autorun"
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "pitchfork"

class FakeWorker
  attr_accessor :deadline
  def initialize
    @deadline = 0
  end
  def update_deadline(timeout)
    self.deadline = Integer(Pitchfork.time_now + timeout)
  end
  def to_log
    "worker=0 gen=0.0 pid=1234"
  end
  def requests_count
    7
  end
end

class FakeServer
  attr_reader :client_timeout, :cleanup_timeout, :soft_timeout, :timeout, :titles, :warnings
  def initialize(client_timeout: 0.4)
    @client_timeout = client_timeout
    @cleanup_timeout = 2
    @soft_timeout = 5
    @timeout = 7
    @titles = []
    @warnings = []
  end
  class Logger
    attr_reader :msgs
    def initialize; @msgs = []; end
    def warn(msg); @msgs << msg; end
    def error(msg); @msgs << msg; end
  end
  def logger
    @logger ||= Logger.new
  end
  def set_process_status(status)
    @titles << status
  end
  def worker_exit(worker); end
end

class TimeoutHandlerTest < Minitest::Test
  def setup
    @server = FakeServer.new
    @worker = FakeWorker.new
    @handler = Pitchfork::HttpServer::TimeoutHandler.new(@server, @worker, nil)
    @handler.timeout_request = Pitchfork::SoftTimeout.request(5, ->(_) {})
  end

  def teardown
    @handler.finished
  end

  def test_phases_are_distinguishable_in_process_title
    @handler.enter_phase(:waiting)
    assert_match(/phase=waiting/, @server.titles.last)
    @handler.begin_reading
    assert_equal :reading, @handler.phase
    assert @handler.instance_variable_get(:@timeout_request).paused?
    assert_match(/phase=reading/, @server.titles.last)
    @handler.begin_processing
    assert_equal :processing, @handler.phase
    refute @handler.instance_variable_get(:@timeout_request).paused?
    assert_match(/phase=processing/, @server.titles.last)
  end

  def test_slow_but_progressing_client_never_times_out
    rd, wr = UNIXSocket.pair
    wr.sync = true
    @handler.begin_reading
    chunks = 4
    total = chunks.times.map do |i|
      sleep 0.25 # under the 0.4s inactivity timeout
      wr.write("chunk#{i}")
      @handler.client_readpartial(rd, 64)
    end.join
    assert_equal "chunk0chunk1chunk2chunk3", total
    wr.close
    rd.close
  end

  def test_stalled_client_raises_client_read_timeout_and_keeps_worker
    rd, wr = UNIXSocket.pair
    @handler.begin_reading
    started = Pitchfork.time_now
    assert_raises(Pitchfork::ClientReadTimeout) do
      @handler.client_readpartial(rd, 64)
    end
    elapsed = Pitchfork.time_now - started
    assert elapsed >= 0.35, "expected to wait client_timeout, waited #{elapsed}"
    assert elapsed < 1.0, "should not wait the full app timeout"
    refute @handler.timed_out?, "worker must not be marked as application-timed-out"
    assert_match(/stalled/, @server.logger.msgs.first.to_s)
    wr.close
    rd.close
  end

  def test_app_budget_is_frozen_during_reading
    req = @handler.instance_variable_get(:@timeout_request)
    before = req.deadline
    @handler.begin_reading
    sleep 0.3
    @handler.begin_processing
    after = req.deadline
    # The application clock was paused: its deadline moves forward by the
    # time spent waiting on the client, keeping the full app budget.
    assert_in_delta before + 0.3, after, 0.15
    refute req.paused?
  end

  def test_paused_time_accumulates_across_repeated_read_cycles
    req = @handler.instance_variable_get(:@timeout_request)
    before = req.deadline
    # Three interspersed read/processing waits of 0.15s each.
    3.times do
      @handler.begin_reading
      sleep 0.15
      @handler.begin_processing
    end
    after = req.deadline
    # Every wait is billed to the client, none to the application: the
    # deadline advances by the sum of all three pauses (~0.45s).
    assert_in_delta before + 0.45, after, 0.18
    refute req.paused?
    assert_equal :processing, @handler.phase
  end
end
