require "helper"
require "stringio"
require "faktory/launcher"

class LauncherLifecycleTest < Minitest::Test
  class FakeManager
    attr_reader :started, :quieted, :stopped, :deadline

    def initialize
      @started = false
      @quieted = false
      @stopped = false
    end

    def start
      @started = true
    end

    def quiet
      @quieted = true
    end

    def stop(deadline)
      @stopped = true
      @deadline = deadline
    end
  end

  class FakeHeartbeatClient
    attr_reader :beats, :closed

    def initialize
      @beats = []
      @closed = false
      @mutex = Mutex.new
    end

    def beat(state, hash = {})
      @mutex.synchronize { @beats << [state, hash] }
      "OK"
    end

    def beat_count
      @mutex.synchronize { @beats.size }
    end

    def close
      @closed = true
    end
  end

  class FakePool
    attr_reader :shutdown_calls, :clients

    def initialize(clients = [])
      @clients = clients
      @shutdown_calls = 0
    end

    def shutdown
      @shutdown_calls += 1
      @clients.each { |client| yield(client) }
    end
  end

  def setup
    @saved_interval = ENV["FAKTORY_HEARTBEAT_INTERVAL"]
    ENV["FAKTORY_HEARTBEAT_INTERVAL"] = "0.2"
    Faktory::Client.worker!("launcher-test-wid")
    @launcher = Faktory::Launcher.new(concurrency: 1, queues: ["default"], timeout: 1)
    @manager = FakeManager.new
    @launcher.manager = @manager
    @heartbeat = FakeHeartbeatClient.new
    @launcher.instance_variable_set(:@heartbeat_client, @heartbeat)
  end

  def teardown
    ENV["FAKTORY_HEARTBEAT_INTERVAL"] = @saved_interval
    @launcher.stop rescue nil
  end

  def test_run_starts_manager_and_periodic_heartbeat_with_shared_wid
    @launcher.run
    assert @manager.started
    thread = @launcher.heartbeat_thread
    refute_nil thread

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 3
    while @heartbeat.beat_count < 2 && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      sleep 0.05
    end
    assert_operator @heartbeat.beat_count, :>=, 2, "heartbeat should tick periodically"
    assert_nil @heartbeat.beats.first[0] # running process reports no state

    @launcher.send(:shutdown_heartbeat)
    assert @heartbeat.closed
    assert_nil @launcher.heartbeat_thread
    assert !thread.alive?
  end

  def test_stop_drains_manager_stops_heartbeat_and_deregisters
    deregistered = false
    @launcher.singleton_class.define_method(:deregister_from_broker) do
      deregistered = true
    end

    @launcher.run
    sleep 0.5
    @launcher.stop

    assert_equal "terminate", @launcher.instance_variable_get(:@current_state)
    assert @manager.quieted
    assert @manager.stopped
    assert deregistered
    assert @heartbeat.closed
    assert_nil @launcher.heartbeat_thread
  end

  def test_quiet_reports_state_on_next_beat
    @launcher.run
    @launcher.quiet
    assert_equal "quiet", @launcher.instance_variable_get(:@current_state)
    assert @manager.quieted

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 3
    until @heartbeat.beats.any? { |state, _| state == "quiet" } ||
          Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
    assert_includes @heartbeat.beats.map(&:first), "quiet"
  end

  def test_close_server_pool_ends_clients_and_allows_recreation
    client = Faktory::Client.allocate
    sock = StringIO.new
    client.instance_variable_set(:@sock, sock)
    Faktory::Connection.register(client)

    pool = FakePool.new([client])
    saved_pool = Faktory.instance_variable_get(:@pool)
    Faktory.instance_variable_set(:@pool, pool)
    begin
      Faktory.close_server_pool
      assert_equal 1, pool.shutdown_calls
      assert_includes sock.string, "END\n"
      assert_nil Faktory.instance_variable_get(:@pool)
      refute_includes Faktory::Connection.clients, client
    ensure
      Faktory.instance_variable_set(:@pool, saved_pool)
      Faktory::Connection.unregister(client)
    end
  end

  def test_use_server_pins_url_and_rotates_pool
    saved_options_url = Faktory.options[:url]
    saved_pool = Faktory.instance_variable_get(:@pool)
    old_pool = FakePool.new
    Faktory.instance_variable_set(:@pool, old_pool)
    begin
      result = Faktory.use_server("tcp://new-broker.example:7419")
      assert_equal "tcp://new-broker.example:7419", result
      assert_equal "tcp://new-broker.example:7419", Faktory.options[:url]
      new_pool = Faktory.instance_variable_get(:@pool)
      assert_kind_of ConnectionPool, new_pool
      assert_equal 1, old_pool.shutdown_calls
    ensure
      Faktory.close_server_pool rescue nil
      Faktory.instance_variable_set(:@pool, saved_pool)
      Faktory.options[:url] = saved_options_url
    end
  end
end
