require_relative "helper"

class TestConnectionPoolDiagnostics < Minitest::Test
  POOL_NAME = "shared-orders"

  class BusyTimeout < ::Timeout::Error; end

  def setup
    # Two distinct pools registered under the same published name. The shared
    # work order only knows the name; each application keeps its own detailed
    # identity inside the pool.
    @pool_a = ConnectionPool.new(name: POOL_NAME, size: 1, timeout: 0) { Object.new }
    @pool_b = ConnectionPool.new(name: POOL_NAME, size: 1, timeout: 0) { Object.new }
    @holders = []
  end

  def teardown
    @holders.each do |thread|
      thread.kill
      thread.join
    end
    ConnectionPool.reset_instances
  end

  def test_successful_borrow_records_no_fault
    @pool_a.with { |conn| refute_nil conn }

    entry = snapshot_for(@pool_a)

    assert_equal 1, entry[:checkouts]
    assert_equal 1, entry[:checkins]
    assert_empty entry[:faults]
    assert_equal 1, entry[:available]
  end

  def test_waiting_but_never_getting_a_connection_is_a_checkout_timeout
    hold_connection(@pool_a)

    error = assert_raises(ConnectionPool::TimeoutError) do
      @pool_a.with { |_| flunk "a connection was never handed out" }
    end

    # Internally the original exception is preserved and its origin is tagged.
    assert_same @pool_a, error.origin_pool
    assert_equal error.message, @pool_a.diagnostics.events.first.error.message

    entry = snapshot_for(@pool_a)
    assert_equal 1, entry[:checkouts]
    assert_equal 0, entry[:checkins]
    fault = entry[:faults].first
    assert_equal :checkout_timeout, fault[:kind]
    assert_kind_of String, fault[:at]
    assert_equal 0, entry[:available]
  end

  def test_failure_after_checkout_is_a_business_timeout
    error = assert_raises(BusyTimeout) do
      @pool_a.with { |_| raise BusyTimeout, "inner work exceeded its deadline" }
    end

    # The raw exception stays available internally.
    assert_same error, @pool_a.diagnostics.events.first.error

    entry = snapshot_for(@pool_a)
    assert_equal 1, entry[:checkouts]
    assert_equal 1, entry[:checkins]
    assert_equal [:business_timeout], entry[:faults].map { |fault| fault[:kind] }
    assert_equal 1, entry[:available]
  end

  def test_nested_same_named_pool_records_the_real_inner_failure
    hold_connection(@pool_b)

    assert_raises(ConnectionPool::TimeoutError) do
      @pool_a.with do |_conn|
        @pool_b.with { |_| flunk "the inner same-named pool never lent a connection" }
      end
    end

    # The inner pool owns the genuine checkout failure.
    inner = snapshot_for(@pool_b)
    assert_equal 1, inner[:checkouts]
    assert_equal 0, inner[:checkins]
    assert_equal [:checkout_timeout], inner[:faults].map { |fault| fault[:kind] }

    # The outer pool held a connection the whole time and points at the inner
    # pool rather than blaming its own borrow path.
    outer = snapshot_for(@pool_a)
    assert_equal 1, outer[:checkouts]
    assert_equal 1, outer[:checkins]
    outer_fault = outer[:faults].first
    assert_equal :nested_checkout_timeout, outer_fault[:kind]
    assert_equal @pool_b.diagnostics.id, outer_fault[:origin]
  end

  def test_proxy_request_timeout_is_classified_like_a_direct_borrow
    wrapper = ConnectionPool::Wrapper.new(name: POOL_NAME, size: 1, timeout: 0) { Object.new }
    wrapped = wrapper.wrapped_pool
    hold_connection(wrapped)

    assert_raises(ConnectionPool::TimeoutError) do
      wrapper.with { |_| flunk "the proxy never obtained a connection" }
    end

    assert_equal [:checkout_timeout],
      snapshot_for(wrapped)[:faults].map { |fault| fault[:kind] }
  end

  def test_public_snapshot_only_exposes_allowed_information
    hold_connection(@pool_a)
    assert_raises(ConnectionPool::TimeoutError) { @pool_a.with { |_| } }

    report = ConnectionPool.pool_diagnostics
    assert_predicate report, :frozen?
    assert_equal [POOL_NAME], report.keys

    entries = report.fetch(POOL_NAME)
    ids = entries.map { |entry| entry[:id] }
    assert_equal [@pool_a.diagnostics.id, @pool_b.diagnostics.id].sort, ids.sort

    entry = entries.find { |item| item[:id] == @pool_a.diagnostics.id }
    assert_predicate entry, :frozen?
    assert_equal(
      [:id, :name, :size, :timeout, :available, :idle, :checkouts, :checkins, :faults],
      entry.keys
    )
    assert_equal POOL_NAME, entry[:name]
    assert_equal 1, entry[:size]
    assert_equal 0.0, entry[:timeout]

    fault = entry[:faults].first
    assert_predicate fault, :frozen?
    assert_equal [:kind, :at], fault.keys
    assert_kind_of String, fault[:at]
  end

  def test_unnamed_pools_are_never_published
    ConnectionPool::Diagnostics.reset_registry!
    GC.start

    ConnectionPool.new(size: 1) { Object.new }.with {}

    assert_empty ConnectionPool.pool_diagnostics
  ensure
    # Re-register the pools created in setup so teardown stays consistent.
    [@pool_a, @pool_b].each { |pool| ConnectionPool::Diagnostics.register(pool.diagnostics) }
  end

  def test_collected_named_pools_leave_the_registry
    pool = ConnectionPool.new(name: "ephemeral", size: 1) { Object.new }
    pool.with {}
    assert_includes ConnectionPool.pool_diagnostics.keys, "ephemeral"

    pool = nil
    GC.start

    refute_includes ConnectionPool.pool_diagnostics.keys, "ephemeral"
  end

  def test_borrow_and_checkin_reconcile_with_the_public_summary
    3.times { @pool_a.with {} }
    holder = hold_connection(@pool_a)
    assert_raises(ConnectionPool::TimeoutError) { @pool_a.with { |_| } }
    release(holder)
    @pool_a.with {}

    entry = snapshot_for(@pool_a)
    # Five successful borrows (the timed-out wait never received a connection);
    # every borrowed connection is checked back in, including the released
    # holder via its `with` ensure block.
    assert_equal 5, entry[:checkouts]
    assert_equal 5, entry[:checkins]
    assert_equal 1, entry[:faults].size
    assert_equal 1, entry[:available]
  end

  private

  def hold_connection(pool)
    thread = Thread.new { pool.with { |_| sleep } }
    Thread.pass until thread.status == "sleep"
    @holders << thread
    thread
  end

  def release(thread)
    thread.kill
    thread.join
    @holders.delete(thread)
  end

  def snapshot_for(pool)
    entries = ConnectionPool.pool_diagnostics.fetch(pool.diagnostics.name)
    entries.find { |entry| entry[:id] == pool.diagnostics.id }
  end
end
