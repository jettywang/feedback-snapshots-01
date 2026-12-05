require_relative "helper"

# Locks down the capacity/monitoring semantics that an `available`-only dashboard
# cannot express. See examples/capacity_probe.rb and docs/capacity_monitoring.md
# for the narrative version and the sampling recipe.
class TestCapacityMonitoring < Minitest::Test
  def teardown
    ConnectionPool.reset_instances
    (@threads || []).each do |thread|
      thread.kill if thread.alive?
      thread.join
    end
  end

  # Read-only view of the internal TimedStack counters plus the lifecycle flag.
  def snapshot(pool)
    stack = pool.instance_variable_get(:@available)
    {
      size: pool.size,
      available: pool.available,
      idle: pool.idle,
      created: stack.instance_variable_get(:@created),
      shutdown: !stack.instance_variable_get(:@shutdown_block).nil?
    }
  end

  # Holds the pool's only object on another thread until a gate is opened.
  def hold_single(pool)
    acquired = Queue.new
    release = Queue.new
    finished = Queue.new
    worker = Thread.new do
      pool.with do |conn|
        acquired.push(conn)
        release.pop
      end
      finished.push(:done)
    end
    held = acquired.pop
    (@threads ||= []) << worker
    [held, release, finished]
  end

  def test_never_created_has_full_capacity_but_no_idle_object
    pool = ConnectionPool.new(size: 1, timeout: 0) { Object.new }

    assert_equal({ size: 1, available: 1, idle: 0, created: 0, shutdown: false },
      snapshot(pool))

    conn = pool.checkout
    assert_kind_of Object, conn
    pool.checkin
  end

  def test_idle_object_is_reused_by_identity
    pool = ConnectionPool.new(size: 1, timeout: 0) { Object.new }
    original = pool.checkout
    pool.checkin

    assert_equal 1, pool.idle
    assert_equal 1, pool.available

    assert_same original, pool.checkout
    pool.checkin
  end

  def test_saturated_pool_reads_zero_and_rejects_a_fast_borrow
    pool = ConnectionPool.new(size: 1, timeout: 0) { Object.new }
    held, _release, _finished = hold_single(pool)

    assert_equal({ size: 1, available: 0, idle: 0, created: 1, shutdown: false },
      snapshot(pool))

    error = assert_raises(ConnectionPool::TimeoutError) { pool.checkout(timeout: 0) }
    assert_includes error.message, "0/1 available"
    assert_kind_of Object, held
  end

  def test_saturation_is_transient_a_return_event_wakes_the_waiter
    pool = ConnectionPool.new(size: 1, timeout: 5) { Object.new }
    held, release, finished = hold_single(pool)

    borrowed = Queue.new
    waiter = Thread.new do
      conn = pool.checkout
      identity = conn.object_id
      pool.checkin
      borrowed.push(identity)
    end
    Thread.pass until waiter.status == "sleep"

    release.push(:go)
    finished.pop
    assert_equal held.object_id, borrowed.pop
    waiter.join
    assert_equal 1, pool.available
  end

  def test_shutdown_pool_keeps_full_available_but_rejects_every_borrow
    pool = ConnectionPool.new(size: 1, timeout: 0) { Object.new }
    pool.checkout
    pool.checkin
    pool.shutdown {}

    assert_equal({ size: 1, available: 1, idle: 0, created: 0, shutdown: true },
      snapshot(pool))

    assert_raises(ConnectionPool::PoolShuttingDownError) { pool.checkout }
  end

  def test_available_alone_conflates_never_created_and_shutdown
    fresh = ConnectionPool.new(size: 1) { Object.new }
    closed = ConnectionPool.new(size: 1) { Object.new }
    closed.shutdown {}

    # Identical public counters, opposite outcomes.
    assert_equal fresh.available, closed.available
    assert_equal fresh.idle, closed.idle

    assert_kind_of Object, fresh.checkout
    assert_raises(ConnectionPool::PoolShuttingDownError) { closed.checkout }
  end

  def test_same_zero_capacity_has_different_fate_under_an_event
    saturated = ConnectionPool.new(size: 1, timeout: 5) { Object.new }
    closed = ConnectionPool.new(size: 1, timeout: 5) { Object.new }
    _held, release, finished = hold_single(saturated)
    closed.shutdown {}

    assert_equal 0, saturated.available
    refute_equal saturated.available, closed.available # closed reads 1, not 0

    # The saturated pool recovers once the held object is returned.
    recovered = Queue.new
    waiter = Thread.new do
      saturated.checkout
      saturated.checkin
      recovered.push(:ok)
    end
    Thread.pass until waiter.status == "sleep"
    release.push(:go)
    finished.pop
    assert_equal :ok, recovered.pop
    waiter.join

    # The closed pool never recovers regardless of events.
    assert_raises(ConnectionPool::PoolShuttingDownError) { closed.checkout }
  end

  def test_lifecycle_flag_separates_states_that_counts_cannot
    fresh = ConnectionPool.new(size: 1) { Object.new }
    idle = ConnectionPool.new(size: 1) { Object.new }
    idle.checkout
    idle.checkin
    saturated = ConnectionPool.new(size: 1) { Object.new }
    _held, _release, _finished = hold_single(saturated)
    closed = ConnectionPool.new(size: 1) { Object.new }
    closed.shutdown {}

    # available alone collapses fresh/idle (1) and closed (1); created + shutdown
    # recover the real distinction.
    refute snapshot(fresh)[:shutdown]
    refute snapshot(idle)[:shutdown]
    assert snapshot(closed)[:shutdown]

    assert_equal 0, snapshot(fresh)[:created]
    assert_equal 1, snapshot(idle)[:created]
    assert_equal 1, snapshot(saturated)[:created]
    assert_equal 0, snapshot(closed)[:created]

    # Only saturated actually has no headroom right now.
    assert_equal 0, saturated.available
    assert_equal 1, fresh.available
    assert_equal 1, idle.available
    assert_equal 1, closed.available
  end
end
