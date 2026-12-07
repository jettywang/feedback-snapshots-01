require 'minitest/autorun'

require 'request_store'

class SchedulerTest < Minitest::Test
  def setup
    RequestStore.clear!
    @scheduler = RequestStore::Scheduler.new
  end

  def teardown
    RequestStore.clear!
  end

  # A check writes its own marker into the request store, yields a snapshot
  # every time it is advanced, and finally reports the marker it can still
  # read from inside its own Fiber.
  def build_check(label, marker, yields = 1)
    @scheduler.start(label) do
      RequestStore.store[:marker] = marker
      yields.times do
        Fiber.yield RequestStore.store[:marker]
      end
      RequestStore.store[:marker]
    end
  end

  def test_two_checks_sharing_a_label_keep_separate_states
    first = build_check('billing', :first, 2)
    second = build_check('billing', :second, 1)

    assert_equal :first, @scheduler.advance(first)
    assert_equal :paused, @scheduler.state_for(first).status

    assert_equal :second, @scheduler.advance(second)

    assert_equal :paused, @scheduler.state_for(first).status
    assert_equal :paused, @scheduler.state_for(second).status
    assert_nil @scheduler.current

    # The shared label never merges the two states: ids and fibers differ.
    first_state = @scheduler.state_for(first)
    second_state = @scheduler.state_for(second)
    refute_equal first_state.id, second_state.id
    assert_equal 'billing', first_state.label
    assert_equal 'billing', second_state.label
    refute_same first, second

    # The first-started check finishes last; each Fiber reads only its own
    # marker through the preserved in-thread request store.
    assert_equal :first, @scheduler.advance(first)
    first_marker = @scheduler.advance(first)
    assert_equal :first, first_marker
    refute @scheduler.active?(first)
    assert_equal :ended, @scheduler.state_for(first).status
    assert_equal :ended, @scheduler.status_of(first)

    second_marker = @scheduler.advance(second)
    assert_equal :second, second_marker
    refute @scheduler.active?(second)
  end

  def test_ending_one_check_only_invalidates_its_own_state
    first = build_check('billing', :first, 1)
    second = build_check('billing', :second, 2)

    @scheduler.advance(first)
    @scheduler.advance(second)
    assert_equal 2, @scheduler.checks.size

    @scheduler.advance(first)

    assert_equal :ended, @scheduler.state_for(first).status
    refute @scheduler.active?(first)
    assert @scheduler.active?(second)
    assert_equal :paused, @scheduler.state_for(second).status
    assert_equal [second], @scheduler.checks.map(&:fiber)
  end

  def test_a_new_check_reusing_a_label_does_not_inherit_old_state
    old = build_check('billing', :old, 1)
    @scheduler.advance(old)
    old_state = @scheduler.state_for(old)
    @scheduler.advance(old)

    assert_equal :ended, old_state.status
    assert_equal :ended, @scheduler.state_for(old).status
    refute @scheduler.active?(old)

    fresh = build_check('billing', :fresh, 1)
    fresh_state = @scheduler.state_for(fresh)

    # Observable before the reused-label check finishes: a brand new state.
    assert_equal :running, fresh_state.status
    refute_equal old_state.id, fresh_state.id
    assert_equal :ended, @scheduler.state_for(old).status
    refute @scheduler.active?(old)

    assert_equal :fresh, @scheduler.advance(fresh)
    assert_equal :paused, fresh_state.status
    assert @scheduler.active?(fresh)

    # Observable after it finishes: only the new state is gone, the old one
    # never comes back into the scheduler's active set.
    assert_equal :fresh, @scheduler.advance(fresh)
    refute @scheduler.active?(fresh)
    assert_equal :ended, fresh_state.status
    assert_equal [], @scheduler.checks
  end

  def test_current_tracks_the_check_actually_executing
    observed = []
    first = @scheduler.start('billing') do
      observed << { label: @scheduler.current.label, fiber: @scheduler.current.fiber }
      Fiber.yield
    end
    second = @scheduler.start('billing') do
      observed << { label: @scheduler.current.label, fiber: @scheduler.current.fiber }
      Fiber.yield
    end

    @scheduler.advance(first)
    @scheduler.advance(second)

    assert_equal 'billing', observed[0][:label]
    assert_same first, observed[0][:fiber]
    assert_same second, observed[1][:fiber]

    # Between advances both are paused and the thread reports no running check.
    assert_nil @scheduler.current

    @scheduler.advance(first)
    assert_nil @scheduler.current
    assert_equal :ended, @scheduler.state_for(first).status
    assert_equal :paused, @scheduler.state_for(second).status
  end

  def test_request_store_reads_remain_fiber_local
    first = build_check('billing', :first, 1)
    second = build_check('billing', :second, 1)

    @scheduler.advance(first)
    @scheduler.advance(second)

    assert_equal :first, @scheduler.advance(first)
    assert_equal :second, @scheduler.advance(second)
    assert_nil RequestStore.store[:marker]
  end

  def test_a_failing_check_only_invalidates_its_own_state
    bad = @scheduler.start('billing') do
      RequestStore.store[:marker] = :bad
      Fiber.yield
      raise 'boom'
    end
    good = build_check('billing', :good, 1)

    @scheduler.advance(bad)
    @scheduler.advance(good)

    assert_raises(RuntimeError) { @scheduler.advance(bad) }
    assert_equal :ended, @scheduler.state_for(bad).status
    refute @scheduler.active?(bad)
    assert @scheduler.active?(good)
    assert_equal :paused, @scheduler.state_for(good).status
    assert_equal :good, @scheduler.advance(good)
  end

  def test_advancing_an_ended_or_unknown_fiber_is_rejected
    check = build_check('billing', :one, 1)
    @scheduler.advance(check)
    @scheduler.advance(check)

    assert_raises(ArgumentError) { @scheduler.advance(check) }
    assert_raises(KeyError) { @scheduler.advance(Fiber.new { :unknown }) }
    assert_equal :unknown, @scheduler.status_of(Fiber.new { :unknown })
  end
end
