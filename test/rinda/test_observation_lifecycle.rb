# frozen_string_literal: false
require 'test/unit'
require 'thread'

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))
require 'rinda/tuplespace'

# A read is a snapshot, not a claim.  Its timeout must leave the record in
# place, and records that differ only by identifier must stay independently
# readable and claimable.  A withdrawn observation stops producing events,
# cannot satisfy a waiting take, and leaves every waiter set empty.
class TestObservationLifecycle < Test::Unit::TestCase

  def setup
    @spaces = []
  end

  def teardown
    @spaces.each do |ts|
      if (keeper = ts.instance_variable_get(:@keeper))
        keeper.kill
        keeper.join(2)
      end
    end
  end

  def new_space(period = 0.02)
    ts = Rinda::TupleSpace.new(period)
    @spaces << ts
    ts
  end

  def waiter_count(ts, name)
    bag = ts.instance_variable_get(name)
    bag.instance_variable_get(:@hash).values.sum do |bin|
      bin.instance_variable_get(:@bin).size
    end
  end

  def wait_for_waiter(ts, name)
    100.times do
      return if waiter_count(ts, name) >= 1
      sleep 0.01
    end
    flunk "waiter did not register in #{name}"
  end

  def test_read_timeout_is_not_a_claim
    ts = new_space(60)
    assert_raise(Rinda::RequestExpiredError) do
      ts.read([:stock, Integer], 0.05)
    end
    assert_equal 0, waiter_count(ts, :@read_waiter)

    ts.write([:stock, 41])
    assert_equal [:stock, 41], ts.read([:stock, nil], 0.2)
    # The snapshot did not consume the record: a real take still gets it.
    assert_equal [:stock, 41], ts.take([:stock, 41], 0.2)
    assert_equal [], ts.read_all([:stock, nil])
  end

  def test_same_shape_different_ids_are_independently_readable
    ts = new_space(60)
    ts.write([:stock, 1001])
    ts.write([:stock, 1002])

    assert_equal [:stock, 1001], ts.read([:stock, 1001], 0.2)
    assert_equal [:stock, 1002], ts.read([:stock, 1002], 0.2)
    assert_equal [[:stock, 1001], [:stock, 1002]], ts.read_all([:stock, nil])

    assert_equal [:stock, 1002], ts.take([:stock, 1002], 0.2)
    assert_equal [[:stock, 1001]], ts.read_all([:stock, nil])
    assert_equal [:stock, 1001], ts.take([:stock, 1001], 0.2)
  end

  def test_replaced_observation_does_not_replay_old_events
    ts = new_space(60)
    old = ts.notify('write', [:stock, nil])
    old.cancel

    replacement = ts.notify('write', [:stock, nil])
    ts.write([:stock, 7])

    assert_equal ['write', [:stock, 7]], replacement.pop
    # The withdrawn observer never sees the write that arrived after its
    # replacement was installed, and no stale entry is left registered.
    ts.write([:stock, 70])
    assert_equal ['write', [:stock, 70]], replacement.pop
    assert_nil old.instance_variable_get(:@queue).pop(true)
    assert_equal 1, waiter_count(ts, :@notify_waiter)
  ensure
    replacement.cancel if replacement
    old.cancel if old
  end

  def test_replaced_observation_does_not_swallow_waiting_take
    ts = new_space(60)
    observer = ts.notify('write', [:stock, nil])
    observer.cancel

    taker = Thread.new { ts.take([:stock, Integer], 2) }
    wait_for_waiter(ts, :@take_waiter)
    ts.write([:stock, 8])

    assert_equal [:stock, 8], taker.value
    assert_equal [], ts.read_all([:stock, nil])
    assert_nil observer.instance_variable_get(:@queue).pop(true)
  ensure
    observer.cancel if observer
  end

  def test_read_and_take_share_a_live_record_without_loss
    ts = new_space(60)
    reader = Thread.new { ts.read([:stock, Integer], 2) }
    wait_for_waiter(ts, :@read_waiter)
    taker = Thread.new { ts.take([:stock, Integer], 2) }
    wait_for_waiter(ts, :@take_waiter)
    ts.write([:stock, 9])

    assert_equal [:stock, 9], reader.value
    assert_equal [:stock, 9], taker.value
    assert_equal [], ts.read_all([:stock, nil])
    assert_equal 0, waiter_count(ts, :@read_waiter)
    assert_equal 0, waiter_count(ts, :@take_waiter)
  end

  def test_expired_write_does_not_satisfy_a_waiting_read
    ts = new_space(60)
    outcome = nil
    reader = Thread.new do
      begin
        outcome = ts.read([:stock, nil], 0.15)
      rescue Rinda::RequestExpiredError
        outcome = :expired
      end
    end
    wait_for_waiter(ts, :@read_waiter)
    ts.write([:stock, 10], true)

    reader.join(2)
    assert_equal :expired, outcome
    assert_equal [], ts.read_all([:stock, nil])
  end

  def test_withdrawn_observation_releases_blocked_pop
    ts = new_space(60)
    observer = ts.notify('write', [:stock, nil])
    received = nil
    consumer = Thread.new do
      received = observer.pop
    end
    sleep 0.05
    observer.cancel

    consumer.join(2)
    assert_equal false, consumer.alive?
    assert_nil received
  end
end
