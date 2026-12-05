require_relative "helper"

class TestConnectionPool < Minitest::Test
  def teardown
    # wipe the `:INSTANCES` const to avoid cross test contamination
    ConnectionPool.reset_instances
  end

  class NetworkConnection
    SLEEP_TIME = 0.02

    def initialize
      @x = 0
    end

    def pass
      Thread.pass
    end

    def do_something(*_args, increment: 1)
      @x += increment
      sleep 0.02
      @x
    end

    def do_something_with_positional_hash(options)
      @x += options[:increment] || 1
      pass
      @x
    end

    def fast
      @x += 1
    end

    def do_something_with_block
      @x += yield
      pass
      @x
    end

    def respond_to?(method_id, *args)
      method_id == :do_magic || super
    end
  end

  class Recorder
    def initialize
      @calls = []
    end

    attr_reader :calls

    def do_work(label)
      @calls << label
    end
  end

  # A legitimate client that provides the registered health check through a
  # dynamic method. Every probe and call is recorded so the test can tell
  # probing apart from actual execution.
  class DynamicHealthClient
    attr_reader :label, :probes, :health_calls, :business_calls

    def initialize(label)
      @label = label
      @probes = []
      @health_calls = 0
      @business_calls = []
    end

    def business_report
      @business_calls << :business_report
      "business-#{@label}"
    end

    def respond_to?(method, include_all = false)
      @probes << method
      super
    end

    def respond_to_missing?(method, _include_all = false)
      method == :health_check
    end

    def method_missing(method, *args, **kwargs, &block)
      if method == :health_check
        @health_calls += 1
        "healthy-#{@label}"
      else
        super
      end
    end
  end

  # A client with ordinary business methods but no health check, neither as a
  # real method nor through dynamic dispatch.
  class PlainBusinessClient
    attr_reader :label, :probes, :business_calls

    def initialize(label)
      @label = label
      @probes = []
      @business_calls = []
    end

    def business_report
      @business_calls << :business_report
      "business-#{@label}"
    end

    def respond_to?(method, include_all = false)
      @probes << method
      super
    end
  end

  # Supplies a controlled sequence of clients so a probe can be served by one
  # object and a later borrow by a different, differently capable object.
  class SequencedClientFactory
    def initialize(clients)
      @clients = clients.dup
      @created = []
    end

    def call
      client = @clients.shift
      raise "test factory created more clients than planned" unless client

      @created << client
      client
    end

    attr_reader :created
  end

  # Counts checkout/checkin entries without changing pool behavior, so tests
  # can assert the real borrow/return traffic behind the wrapper entries.
  class CountingPool < ConnectionPool
    attr_reader :checkout_count, :checkin_count

    def initialize(**options, &block)
      @checkout_count = 0
      @checkin_count = 0
      super(**options, &block)
    end

    def checkout(**kwargs)
      @checkout_count += 1
      super
    end

    def checkin(**kwargs)
      @checkin_count += 1
      super
    end
  end

  def use_pool(pool, size)
    Array.new(size) {
      Thread.new do
        pool.with { sleep }
      end
    }.each do |thread|
      Thread.pass until thread.status == "sleep"
    end
  end

  def kill_threads(threads)
    threads.each(&:kill)
    threads.each(&:join)
  end

  def test_basic_multithreaded_usage
    pool_size = 5
    pool = ConnectionPool.new(size: pool_size) { NetworkConnection.new }
    generations = 3

    result = Array.new(pool_size * generations) {
      Thread.new do
        pool.with do |net|
          net.do_something
        end
      end
    }.map(&:value)

    assert_equal((1..generations).cycle(pool_size).sort, result.sort)
  end

  def test_timeout
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    thread = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while thread.status == "run"

    assert_raises Timeout::Error do
      pool.with { |net| net.do_something }
    end

    thread.join

    pool.with do |conn|
      refute_nil conn
    end
  end

  def test_with
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.with do
      Thread.new {
        assert_raises Timeout::Error do
          pool.checkout
        end
      }.join
    end

    assert Thread.new { pool.checkout }.join
  end

  def test_then
    pool = ConnectionPool.new { Object.new }

    assert_equal pool.method(:then), pool.method(:with)
  end

  def test_with_timeout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    assert_raises Timeout::Error do
      Timeout.timeout(0.01) do
        pool.with do |obj|
          assert_equal 0, pool.available
          sleep 0.015
        end
      end
    end
    assert_equal 1, pool.available
    # Timeout.timeout creates a watcher thread and does not provide a way to
    # shut it down so we have to disable maxitest's extra thread paranoia or
    # else it will trigger a test failure.
    skip_maxitest_extra_threads
  end

  def skip_maxitest_extra_threads
    @maxitest_threads_before = Thread.list
  end

  def test_invalid_size
    assert_raises ArgumentError, TypeError do
      ConnectionPool.new(timeout: 0, size: nil) { Object.new }
    end
    assert_raises ArgumentError, TypeError do
      ConnectionPool.new(timeout: 0, size: "") { Object.new }
    end
  end

  def test_handle_interrupt_ensures_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    def pool.checkout(**options)
      sleep 0.015
      super
    end

    action = lambda do
      Timeout.timeout(0.01) do
        pool.with do |obj|
          # Timeout::Error will be triggered by any non-trivial Ruby code
          # executed here since it couldn't be raised during checkout.
          # It looks like setting a local variable does not trigger
          # the Timeout check in MRI 2.2.1.
          obj.tap { obj.hash }
        end
      end
    end

    assert_raises Timeout::Error, &action
    assert_equal 1, pool.available
  end

  def test_explicit_return
    pool = ConnectionPool.new(timeout: 0, size: 1) {
      mock = Minitest::Mock.new
      def mock.disconnect!
        raise "should not disconnect upon explicit return"
      end

      mock
    }

    pool.with do |conn|
      return true
    end
  end

  def test_with_timeout_override
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }

    t = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while t.status == "run"

    assert_raises Timeout::Error do
      pool.with { |net| net.do_something }
    end

    pool.with(timeout: 2 * NetworkConnection::SLEEP_TIME) do |conn|
      refute_nil conn
    end
  end

  def test_with_options
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    stack = pool.instance_variable_get(:@available)

    def stack.connection_stored?(opts)
      raise opts.to_s
    end

    options = {foo: 123}
    e = assert_raises do
      pool.with(**options) {}
    end

    assert_equal e.message, options.to_s
  end

  def test_with_options_on_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    stack = pool.instance_variable_get(:@available)
    stored_options = []

    stack.define_singleton_method(:store_connection) do |connection, **options|
      stored_options << options
      super(connection, **options)
    end

    pool.with(role: :replica) do
      pool.with(role: :primary) {}
    end

    assert_equal [{role: :replica}], stored_options
  end

  def test_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    conn = pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.checkin

    assert_same conn, Thread.new { pool.checkout }.value
  end

  def test_discard
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_discard_with_argument
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection { |conn| assert_kind_of NetworkConnection, conn }
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_discard_with_argument_and_error
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection { |conn| raise "boom" }
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_returns_value
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    assert_equal 1, pool.with { |o| 1 }
  end

  def test_checkin_never_checkout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    e = assert_raises(ConnectionPool::Error) { pool.checkin }
    assert_equal "no connections are checked out", e.message
  end

  def test_checkin_no_current_checkout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.checkout
    pool.checkin

    assert_raises ConnectionPool::Error do
      pool.checkin
    end
  end

  def test_checkin_twice
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.checkout
    pool.checkout

    pool.checkin

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.checkin

    assert Thread.new { pool.checkout }.join
  end

  def test_checkout
    pool = ConnectionPool.new(size: 1) { NetworkConnection.new }

    conn = pool.checkout

    assert_kind_of NetworkConnection, conn

    assert_same conn, pool.checkout
  end

  def test_checkout_multithread
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }
    conn = pool.checkout

    t = Thread.new {
      pool.checkout
    }

    refute_same conn, t.value
  end

  def test_checkout_timeout
    pool = ConnectionPool.new(timeout: 0, size: 0) { Object.new }

    assert_raises Timeout::Error do
      pool.checkout
    end
  end

  def test_checkout_timeout_override
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }

    thread = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while thread.status == "run"

    assert_raises Timeout::Error do
      pool.checkout
    end

    assert pool.checkout(timeout: 2 * NetworkConnection::SLEEP_TIME)
  end

  def test_passthru
    pool = ConnectionPool.wrap(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    assert_equal 1, pool.do_something
    assert_equal 2, pool.do_something
    assert_equal 5, pool.do_something_with_block { 3 }
    assert_equal 6, pool.with { |net| net.fast }
    assert_equal 8, pool.do_something(increment: 2)
    assert_equal 10, pool.do_something_with_positional_hash({:increment => 2, :symbol_key => 3, "string_key" => 4})
  end

  def test_passthru_respond_to
    pool = ConnectionPool.wrap(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    assert pool.respond_to?(:with)
    assert pool.respond_to?(:do_something)
    assert pool.respond_to?(:do_magic)
    refute pool.respond_to?(:do_lots_of_magic)
  end

  def test_return_value
    pool = ConnectionPool.new(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    result = pool.with { |net|
      net.fast
    }
    assert_equal 1, result
  end

  def test_heavy_threading
    pool = ConnectionPool.new(timeout: 0.5, size: 3) { NetworkConnection.new }

    threads = Array.new(20) {
      Thread.new do
        pool.with do |net|
          sleep 0.01
        end
      end
    }

    threads.map { |thread| thread.join }
  end

  def test_reuses_objects_when_pool_not_saturated
    pool = ConnectionPool.new(size: 5) { NetworkConnection.new }

    ids = 10.times.map {
      pool.with { |c| c.object_id }
    }

    assert_equal 1, ids.uniq.size
  end

  def test_nested_checkout
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1) { recorder }
    pool.with do |r_outer|
      @other = Thread.new { |t|
        pool.with do |r_other|
          r_other.do_work("other")
        end
      }

      pool.with do |r_inner|
        r_inner.do_work("inner")
      end

      Thread.pass

      r_outer.do_work("outer")
    end

    @other.join

    assert_equal ["inner", "outer", "other"], recorder.calls
  end

  def test_nested_discard
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1, timeout: 0.01) { {recorder: recorder} }
    pool.with do |r_outer|
      @other = Thread.new { |t|
        pool.with do |r_other|
          r_other[:recorder].do_work("other")
        end
      }

      pool.with do |r_inner|
        @inner = r_inner
        r_inner[:recorder].do_work("inner")
        pool.discard_current_connection
      end

      Thread.pass

      r_outer[:recorder].do_work("outer")
    end

    @other.join

    assert_equal ["inner", "outer", "other"], recorder.calls
    refute_same @inner, pool.checkout
  end

  def test_shutdown_is_executed_for_all_connections
    recorders = []

    pool = ConnectionPool.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool pool, 3

    pool.shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal %w[shutdown shutdown shutdown], recorders.map { |r| r.calls }.flatten
  end

  def test_checkout_after_reload_cannot_create_new_connections_beyond_size
    pool = ConnectionPool.new(size: 1, name: "bob") { Object.new }
    threads = use_pool pool, 1
    pool.reload {}
    assert_raises ConnectionPool::TimeoutError do
      pool.checkout(timeout: 0)
    end
  ensure
    kill_threads(threads) if threads
  end

  def test_raises_error_after_shutting_down
    pool = ConnectionPool.new(size: 1) { true }

    pool.shutdown {}

    assert_raises ConnectionPool::PoolShuttingDownError do
      pool.checkout
    end
  end

  def test_runs_shutdown_block_asynchronously_if_connection_was_in_use
    recorders = []

    pool = ConnectionPool.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool pool, 2

    pool.checkout

    pool.shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal [["shutdown"], ["shutdown"], []], recorders.map { |r| r.calls }

    pool.checkin

    assert_equal [["shutdown"], ["shutdown"], ["shutdown"]], recorders.map { |r| r.calls }
  end

  def test_raises_an_error_if_shutdown_is_called_without_a_block
    pool = ConnectionPool.new(size: 1) {}

    assert_raises ArgumentError do
      pool.shutdown
    end
  end

  def test_shutdown_is_executed_for_all_connections_in_wrapped_pool
    recorders = []

    wrapper = ConnectionPool::Wrapper.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool wrapper, 3

    wrapper.pool_shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal [["shutdown"]] * 3, recorders.map { |r| r.calls }
  end

  def test_reap_removes_idle_connections
    recorders = []
    pool = ConnectionPool.new(size: 1) do
      Recorder.new.tap { |r| recorders << r }
    end

    pool.with { |conn| conn }

    assert_equal 1, pool.idle

    pool.reap(idle_seconds: 0) { |recorder| recorder.do_work("reap") }

    assert_equal 0, pool.idle
    assert_equal [["reap"]], recorders.map(&:calls)
  end

  def test_reap_removes_all_idle_connections
    recorders = []
    pool = ConnectionPool.new(size: 3) do
      Recorder.new.tap { |r| recorders << r }
    end
    threads = use_pool(pool, 3)
    kill_threads(threads)

    assert_equal 3, pool.idle

    pool.reap(idle_seconds: 0) { |recorder| recorder.do_work("reap") }

    assert_equal 0, pool.idle
    assert_equal [["reap"]] * 3, recorders.map(&:calls)
  end

  def test_reap_does_not_remove_connections_if_outside_idle_time
    pool = ConnectionPool.new(size: 1) { Object.new }

    pool.with { |conn| conn }

    pool.reap(idle_seconds: 1000) { |conn| flunk "should not reap active connection" }
  end

  def test_idle_returns_number_of_idle_connections
    pool = ConnectionPool.new(size: 1) { Object.new }

    assert_equal 0, pool.idle

    pool.checkout

    assert_equal 0, pool.idle

    pool.checkin

    assert_equal 1, pool.idle
  end

  def test_idle_with_multiple_connections
    pool = ConnectionPool.new(size: 3) { Object.new }

    assert_equal 0, pool.idle

    threads = use_pool(pool, 3)

    assert_equal 0, pool.idle

    kill_threads(threads)

    assert_equal 3, pool.idle
  end

  def test_reap_raises_error_after_shutting_down
    pool = ConnectionPool.new(size: 1) { true }

    pool.shutdown {}

    assert_raises ConnectionPool::PoolShuttingDownError do
      pool.reap(idle_seconds: 0) {}
    end
  end

  def test_wrapper_wrapped_pool
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }
    assert_equal ConnectionPool, wrapper.wrapped_pool.class
  end

  def test_wrapper_method_missing
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }

    assert_equal 1, wrapper.fast
  end

  def test_wrapper_respond_to_eh
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }

    assert_respond_to wrapper, :with

    assert_respond_to wrapper, :fast
    refute_respond_to wrapper, :"nonexistent method"
  end

  def test_wrapper_with
    wrapper = ConnectionPool::Wrapper.new(timeout: 0, size: 1) { Object.new }

    wrapper.with do
      Thread.new {
        assert_raises Timeout::Error do
          wrapper.with { flunk "connection checked out :(" }
        end
        assert_raises Timeout::Error do
          wrapper.with(timeout: 0.1) { flunk "connection checked out :(" }
        end
      }.join
    end

    assert Thread.new { wrapper.with {} }.join
  end

  class ConnWithEval
    def eval(arg)
      "eval'ed #{arg}"
    end
  end

  def test_wrapper_kernel_methods
    wrapper = ConnectionPool::Wrapper.new(timeout: 0, size: 1) { ConnWithEval.new }

    assert_equal "eval'ed 1", wrapper.eval(1)
  end

  def test_wrapper_with_connection_pool
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1) { recorder }
    wrapper = ConnectionPool::Wrapper.new(pool: pool)

    pool.with { |r| r.do_work("with") }
    wrapper.do_work("wrapped")

    assert_equal ["with", "wrapped"], recorder.calls
  end

  def test_monitoring_registered_check_probe_and_call_share_rule
    client = DynamicHealthClient.new("capable")
    pool = CountingPool.new(size: 1, timeout: 1) { client }
    monitor = ConnectionPool::Wrapper.new(pool: pool, monitoring_methods: [:health_check])

    assert_equal [:health_check], monitor.monitoring_methods
    assert_same pool, monitor.wrapped_pool

    # The probe borrows the current object and confirms the dynamic method;
    # probing must not execute the health check itself.
    assert monitor.respond_to?(:health_check)
    assert_equal [:health_check], client.probes
    assert_equal 0, client.health_calls
    assert_equal 1, pool.checkout_count
    assert_equal 1, pool.checkin_count
    assert_equal 1, pool.idle

    # The real call goes through the same registered rule, borrows again and
    # invokes the dynamic check on the same current object.
    assert_equal "healthy-capable", monitor.health_check
    assert_equal 1, client.health_calls
    assert_equal 2, pool.checkout_count
    assert_equal 2, pool.checkin_count
    assert_equal 1, pool.idle
  end

  def test_monitoring_unregistered_business_method_never_borrows_or_forwards
    client = DynamicHealthClient.new("internal")
    pool = CountingPool.new(size: 1) { client }
    monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: pool)

    assert_equal [:health_check], monitor.monitoring_methods

    checkout_count = pool.checkout_count
    refute monitor.respond_to?(:business_report)
    assert_equal checkout_count, pool.checkout_count
    assert_equal [], client.business_calls

    error = assert_raises(NoMethodError) { monitor.business_report }
    assert_match(/monitoring permission allows only/, error.message)
    assert_equal checkout_count, pool.checkout_count
    assert_equal [], client.business_calls
    assert_equal 0, client.probes.size

    # An explicitly empty permission list grants no client methods at all.
    locked = ConnectionPool::Wrapper.new(pool: pool, monitoring_methods: [])
    refute locked.respond_to?(:health_check)
    assert_raises(NoMethodError) { locked.health_check }
    assert_equal checkout_count, pool.checkout_count
    assert_equal 0, client.health_calls
  end

  def test_monitoring_does_not_cache_probe_across_client_replacement
    first = DynamicHealthClient.new("previous")
    second = PlainBusinessClient.new("replacement")
    factory = SequencedClientFactory.new([first, second])
    pool = CountingPool.new(size: 1, timeout: 1) { factory.call }
    monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: pool)
    app = ConnectionPool::Wrapper.new(pool: pool)

    # First probe is served by the previous, health-capable object.
    assert monitor.respond_to?(:health_check)
    assert_equal [:health_check], first.probes
    assert_equal 0, first.health_calls
    assert_equal [first], factory.created
    assert_equal 1, pool.idle

    # Unregistered business methods are blocked at the monitoring entry
    # without any borrow, even while the capable client is still pooled.
    before = pool.checkout_count
    refute monitor.respond_to?(:business_report)
    assert_raises(NoMethodError) { monitor.business_report }
    assert_equal before, pool.checkout_count
    assert_equal [], first.business_calls

    # The pool replaces the probed client before the real monitoring call.
    discarded = []
    pool.with do |connection|
      assert_same first, connection
      pool.discard_current_connection { |client| discarded << client }
    end
    assert_equal [first], discarded
    assert_equal 0, pool.idle

    # The registered call borrows the replacement, which cannot answer the
    # check; the earlier true probe must not be cached as a permanent ability.
    call_checkouts = pool.checkout_count
    call_checkins = pool.checkin_count
    assert_raises(NoMethodError) { monitor.health_check }
    assert_equal call_checkouts + 1, pool.checkout_count
    assert_equal call_checkins + 1, pool.checkin_count
    assert_equal [first, second], factory.created
    assert_equal 0, first.health_calls
    assert_equal [:health_check], second.probes
    assert_equal 1, pool.idle # the failed call still checked the connection back in

    # Probing again evaluates the current object and now reports unavailable.
    probe_checkouts = pool.checkout_count
    refute monitor.respond_to?(:health_check)
    assert_equal probe_checkouts + 1, pool.checkout_count
    assert_equal [:health_check, :health_check], second.probes
    assert_equal [first, second], factory.created

    # The internal application keeps the unrestricted full proxy on the same
    # pool and reaches the ordinary business method on the current object.
    probe_before = pool.checkout_count
    assert app.respond_to?(:business_report)
    assert_equal probe_before + 1, pool.checkout_count

    call_before = pool.checkout_count
    assert_equal "business-replacement", app.business_report
    assert_equal call_before + 1, pool.checkout_count
    assert_equal [:business_report], second.business_calls

    # The full proxy remains truthful about the replacement's capabilities.
    refute app.respond_to?(:health_check)
    assert_raises(NoMethodError) { app.health_check }
    assert_equal 1, pool.idle
  end

  def test_monitoring_wait_failure_preserves_timeout_and_return
    client = DynamicHealthClient.new("held")
    factory = SequencedClientFactory.new([client])
    pool = CountingPool.new(size: 1, timeout: 0.05) { factory.call }
    monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: pool)

    started = Queue.new
    release = Queue.new
    holder = Thread.new do
      pool.with do |connection|
        assert_same client, connection
        started.push(true)
        release.pop
      end
    end
    started.pop

    begin
      probe_error = assert_raises(ConnectionPool::TimeoutError) do
        monitor.respond_to?(:health_check)
      end
      assert_kind_of Timeout::Error, probe_error

      call_error = assert_raises(ConnectionPool::TimeoutError) do
        monitor.health_check
      end
      assert_kind_of Timeout::Error, call_error
    ensure
      release.push(true)
      holder.join
    end

    # Timed-out borrows create no extra connections and leave no lease held.
    assert_equal [client], factory.created
    assert_equal 1, pool.idle
    assert_equal 1, pool.available

    # Existing timeout/return behavior leaves the pool fully usable.
    assert_equal "healthy-held", monitor.health_check
    assert_equal 1, client.health_calls
    assert_equal 1, pool.idle
  end

  def test_monitoring_permission_option_works_through_wrap_and_string_names
    wrapper = ConnectionPool.wrap(size: 1, timeout: 1, monitoring_methods: [:health_check, "ping"]) do
      DynamicHealthClient.new("wrapped")
    end

    assert_equal [:health_check, :ping], wrapper.monitoring_methods
    assert wrapper.respond_to?(:health_check)
    # A registered name is still confirmed live: this client has no :ping.
    refute wrapper.respond_to?(:ping)

    default = ConnectionPool::Wrapper.new { DynamicHealthClient.new("default") }
    assert_nil default.monitoring_methods
    assert_equal "business-default", default.business_report
  end

  def test_monitoring_view_can_be_derived_from_full_proxy
    app = ConnectionPool::Wrapper.new(size: 1, timeout: 1) { DynamicHealthClient.new("shared") }

    monitor = app.monitoring([:health_check])
    assert_kind_of ConnectionPool::Wrapper, monitor
    assert_equal ConnectionPool::Wrapper, monitor.class
    assert monitor.is_a?(ConnectionPool::Wrapper)
    assert_includes monitor.inspect, "monitoring_methods=[:health_check]"
    assert_equal monitor.inspect, monitor.to_s
    assert_same app.wrapped_pool, monitor.wrapped_pool
    assert_equal [:health_check], monitor.monitoring_methods

    assert monitor.respond_to?(:health_check)
    assert_equal "healthy-shared", monitor.health_check
    refute monitor.respond_to?(:business_report)
    assert_raises(NoMethodError) { monitor.business_report }

    # The deriving wrapper remains the full proxy and is unaffected.
    assert_nil app.monitoring_methods
    assert app.respond_to?(:business_report)
    assert_equal "business-shared", app.business_report
  end

  def test_stats_without_active_connection
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }

    assert_equal(2, pool.size)
    assert_equal(2, pool.available)
  end

  def test_stats_with_active_connection
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }

    pool.with do
      assert_equal(1, pool.available)
    end
  end

  def test_stats_with_string_size
    pool = ConnectionPool.new(size: "2") { NetworkConnection.new }

    pool.with do
      assert_equal(2, pool.size)
      assert_equal(1, pool.available)
    end
  end

  def test_after_fork_callback
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    ConnectionPool.after_fork
    refute_equal(prefork_connection, pool.with { |c| c })
  end

  def test_after_fork_callback_being_skipped
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: false) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    ConnectionPool.after_fork
    assert_equal(prefork_connection, pool.with { |c| c })
  end

  def test_after_fork_callback_checkin
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.checkout
    assert_equal(prefork_connection, pool.checkout)
    ConnectionPool.after_fork
    refute_equal(prefork_connection, pool.checkout)
  end

  def test_automatic_after_fork_callback
    skip("MRI 3.1 feature") unless Process.respond_to?(:_fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    pid = fork do
      refute_equal(prefork_connection, pool.with { |c| c })
      exit!(0)
    end
    assert_equal(prefork_connection, pool.with { |c| c })
    _, status = Process.waitpid2(pid)
    assert_predicate(status, :success?)
  end

  def test_ractors_pool_usage
    begin
      Ractor
    rescue NameError
      skip("Ractor not available")
    end

    silence_warnings do
      obj = "mike"
      r = Ractor.new(obj) do |copy|
        # verify we can create a pool in a Ractor and that we can
        pool = ConnectionPool.new(auto_reload_after_fork: false) { copy }
        checkedout = nil
        pool.with { |y| checkedout = y }
        checkedout
      end

      result = (RUBY_VERSION < "4") ? r.take : r.value
      assert_equal obj, result # same string but different String instance
      refute_equal obj.object_id, result.object_id # was copied across Ractor boundary
    end
  end
end
