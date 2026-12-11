# frozen_string_literal: false
require 'test/unit'
require 'drb/observer'

module DRbTests
  class DRbObservableTest < Test::Unit::TestCase
    class Publisher
      include DRb::DRbObservable
    end

    class Recorder
      attr_reader :events

      def initialize
        @events = []
      end

      def update(*args)
        @events << args
      end
    end

    class Failing
      attr_reader :calls

      def initialize
        @calls = 0
      end

      def update(*)
        @calls += 1
        raise "connection gone"
      end
    end

    def test_notifies_current_subscribers
      publisher = Publisher.new
      one = Recorder.new
      two = Recorder.new
      publisher.add_observer(one)
      publisher.add_observer(two)

      publisher.changed
      publisher.notify_observers(1, 2)

      assert_equal([[1, 2]], one.events)
      assert_equal([[1, 2]], two.events)
      assert_equal(2, publisher.count_observers)
    end

    def test_unsubscribed_receiver_is_never_notified
      publisher = Publisher.new
      stale = Recorder.new
      publisher.add_observer(stale)
      publisher.delete_observer(stale)

      publisher.changed
      publisher.notify_observers(:ping)

      assert_empty(stale.events)
      assert_equal(0, publisher.count_observers)
    end

    def test_failing_observer_is_pruned_but_others_keep_working
      publisher = Publisher.new
      failing = Failing.new
      healthy = Recorder.new
      publisher.add_observer(failing)
      publisher.add_observer(healthy)

      publisher.changed
      assert_nothing_raised { publisher.notify_observers(:x) }

      assert_equal(1, failing.calls)
      assert_equal([[:x]], healthy.events)
      assert_equal(1, publisher.count_observers)

      # The pruned receiver must not be resurrected on the next notification.
      publisher.changed
      publisher.notify_observers(:y)
      assert_equal(1, failing.calls)
      assert_equal([[:x], [:y]], healthy.events)
    end

    def test_slow_callback_does_not_block_resubscription
      publisher = Publisher.new
      queue = Thread::Queue.new
      slow = Object.new
      slow.define_singleton_method(:update) do
        queue.pop # block until the test performs a concurrent resubscribe
      end
      publisher.add_observer(slow, :update)

      publisher.changed
      notifier = Thread.new { publisher.notify_observers(:slow) }

      # While the long callback is still in flight, a legal resubscribe must
      # succeed immediately rather than wait on the notification's iteration.
      sleep(0.05)
      assert_nothing_raised { publisher.add_observer(slow, :update) }
      queue.push(:release)
      notifier.join

      assert_equal(1, publisher.count_observers)
    end

    def test_concurrent_subscribe_and_notify_do_not_corrupt_the_set
      publisher = Publisher.new
      recorders = Array.new(8) { Recorder.new }
      recorders.each { |r| publisher.add_observer(r) }

      threads = []
      threads << Thread.new do
        50.times do
          extra = Recorder.new
          publisher.add_observer(extra)
          publisher.delete_observer(extra)
        end
      end
      threads << Thread.new do
        50.times do
          publisher.changed
          publisher.notify_observers(:tick)
        end
      end
      threads.each(&:join)

      # Original healthy subscribers remain registered and were all reachable.
      assert_equal(recorders.size, publisher.count_observers)
      assert(recorders.all? { |r| !r.events.empty? })
    end

    def test_health_update_p95_under_100ms
      publisher = Publisher.new
      50.times { publisher.add_observer(Recorder.new) }

      latencies = Array.new(200) do
        start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        publisher.changed
        publisher.notify_observers(:health)
        (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0
      end

      sorted = latencies.sort
      p95 = sorted[(sorted.size * 0.95).floor]
      assert(p95 < 100.0, "P95 notification latency was #{p95.round(2)}ms")
    end
  end
end
