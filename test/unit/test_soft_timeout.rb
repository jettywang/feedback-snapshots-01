# frozen_string_literal: true
require 'test_helper'

module Pitchfork
  class TestSoftTimeout < Test
    def test_soft_timeout
      called = []
      timeout = SoftTimeout.request(0.5, -> (thread) { called << thread })
      sleep 1
      assert_equal [Thread.current], called
      assert_predicate timeout, :done?
    ensure
      timeout&.finished
    end

    def test_extend_deadline
      called = []
      timeout = SoftTimeout.request(0.5, -> (thread) { called << thread })
      timeout.extend_deadline(2)
      sleep 1
      assert_equal [], called
      refute_predicate timeout, :done?
    ensure
      timeout&.finished
    end

    def test_interrupt_rechecks_a_concurrently_extended_deadline
      called = []
      timeout = SoftTimeout.request(0.05, -> (thread) { called << thread })
      timeout.extend_deadline(1)

      sleep 0.1
      refute timeout.interrupt, "interrupt fired despite the extended deadline"
      assert_equal [], called
      refute_predicate timeout, :done?
    ensure
      timeout&.finished
    end

    def test_timeout_delivery_rechecks_deadline_extended_after_expiry
      # Simulate a watcher that observed the old deadline, then lost the race
      # to an application extension before it delivered the timeout.
      called = 0
      timeout = SoftTimeout::Request.new(Thread.current, 0.01, -> (_thread) { called += 1 })
      sleep 0.05

      timeout.extend_deadline(10)
      refute timeout.interrupt, "interrupt fired after the request was extended"
      assert_equal 0, called
      refute_predicate timeout, :done?
    ensure
      timeout&.finished
    end

    def test_extend_deadline_after_timeout_does_not_revive_the_request
      called = []
      timeout = SoftTimeout.request(0.01, -> (thread) { called << thread })
      sleep 0.1

      timeout.extend_deadline(10)
      assert_predicate timeout, :done?
      assert_equal 1, called.size
    ensure
      timeout&.finished
    end

    def test_extend_deadline_yields_only_while_incomplete
      yielded = []
      timeout = SoftTimeout.request(5, -> (_thread) {})

      timeout.extend_deadline(2) { yielded << :before_finish }
      assert_equal [:before_finish], yielded

      timeout.finished
      timeout.extend_deadline(2) { yielded << :after_finish }
      assert_equal [:before_finish], yielded
    ensure
      timeout&.finished
    end

    def test_cancel
      called = []
      timeout = SoftTimeout.request(0.5, -> (thread) { called << thread })
      timeout.finished
      sleep 1
      assert_equal [], called
      assert_predicate timeout, :done?
    end

    def test_extending_the_request_also_extends_the_worker_deadline
      server = HttpServer.allocate
      worker = Worker.new(0, pid: 42)
      worker.update_deadline(60)
      handler = HttpServer::TimeoutHandler.new(server, worker, nil)
      handler.timeout_request = SoftTimeout.request(60, handler)

      before = worker.deadline
      handler.extend_deadline(10)
      assert_equal before + 10, worker.deadline
    ensure
      handler&.finished
    end

    def test_prepare_timeout_starts_the_request_with_a_full_hard_budget
      server = HttpServer.allocate
      server.instance_variable_set(:@soft_timeout, 20)
      server.instance_variable_set(:@timeout, 22)
      server.instance_variable_set(:@after_worker_timeout, nil)

      worker = Worker.new(0, pid: 42)
      worker.update_deadline(1)

      handler = server.send(:prepare_timeout, worker)
      assert_operator worker.deadline, :>=, Pitchfork.time_now(true) + 22
    ensure
      handler&.finished
    end
  end
end
