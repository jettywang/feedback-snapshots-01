# frozen_string_literal: true

require_relative "../.feedback/offline_helper"
require "sidekiq/scheduled_enqueue"

module Sidekiq
  module ScheduledEnqueue
    # A client middleware that can stop selected jobs, proving the middleware
    # boundary is really crossed before the write.
    class StoppingMiddleware
      def call(_worker_class, job, _queue, _redis_pool)
        yield unless job["args"].include?("stop")
      end
    end

    class EnqueuerTest < Minitest::Test
      SET = "schedule"
      NOW = 1_000.0

      def setup
        @store = FakeStore.new
        @chain = Sidekiq::Middleware::Chain.new
        @chain.add(StoppingMiddleware)
        @enqueuer = Enqueuer.new(store: @store, middleware: @chain, now: -> { NOW })
      end

      def job(jid, queue, *args)
        {
          "class" => "FeedbackWorker",
          "args" => args,
          "queue" => queue,
          "jid" => jid,
          "created_at" => 900
        }
      end

      # Seed three due jobs in a fixed due order. Their scores establish the
      # expected claim order regardless of Hash iteration quirks.
      def seed_due_jobs
        @store.schedule(SET, job("jid-before", "alpha", 1), NOW - 30)
        @store.schedule(SET, job("jid-missing", "beta", 2), NOW - 20)
        @store.schedule(SET, job("jid-ok", "gamma", 3), NOW - 10)
      end

      def test_preserves_job_ids_and_claim_order_on_the_happy_path
        seed_due_jobs
        claimed = @enqueuer.run(SET)

        assert_equal %w[jid-before jid-missing jid-ok], claimed
        assert_equal %w[jid-before jid-missing jid-ok], @enqueuer.journal.jids
        positions = @enqueuer.journal.entries.to_h { |e| [e.jid, e.position] }
        assert_equal({"jid-before" => 0, "jid-missing" => 1, "jid-ok" => 2}, positions)
        assert_equal %w[jid-ok], @store.queue_jids("gamma")
      end

      def test_distinguishes_pre_write_failure_missing_receipt_and_success
        seed_due_jobs
        @store.inject_fault("jid-before", :before_write)
        @store.inject_fault("jid-missing", :after_write)
        # jid-ok is left untouched and must succeed.

        @enqueuer.run(SET)

        # On-call categories, directly answerable from the journal.
        assert_equal %w[jid-before], @enqueuer.still_planned
        assert_equal %w[jid-missing], @enqueuer.maybe_in_queue
        assert_equal %w[jid-ok], @enqueuer.confirmed_enqueued

        before = @enqueuer.journal.fetch("jid-before")
        missing = @enqueuer.journal.fetch("jid-missing")
        ok = @enqueuer.journal.fetch("jid-ok")

        assert_equal State::FAILED_BEFORE_WRITE, before.state
        assert_equal State::RECEIPT_MISSING, missing.state
        assert_equal State::SETTLED, ok.state

        # Pre-write failure: nothing was written and the job is absent.
        assert_equal 0, @store.queue_size("alpha")
        refute_includes @store.queue_jids("beta"), "jid-before"

        # Missing receipt: the write actually landed despite the raised error.
        assert_equal %w[jid-missing], @store.queue_jids("beta")

        # Success: confirmed present in its target queue.
        assert_equal %w[jid-ok], @store.queue_jids("gamma")

        # Every claimed job carries an ordered transition trail as evidence.
        [before, missing, ok].each do |entry|
          assert(entry.transitions.size >= 2, "expected evidence for #{entry.jid}")
          assert_equal State::PLANNED, entry.transitions.first.state
        end
        # A before-write fault leaves no "write issued" evidence at all.
        refute_includes before.transitions.map(&:state), State::ENQUEUED
        # The timed-out write really was issued, then lost its receipt.
        assert_includes missing.transitions.map(&:state), State::ENQUEUED
        assert_includes ok.transitions.map(&:state), State::CONFIRMED
      end

      def test_audit_log_records_each_fake_storage_command_in_order
        seed_due_jobs
        @store.inject_fault("jid-before", :before_write)
        @store.inject_fault("jid-missing", :after_write)

        @store.reset_audit_trail
        @enqueuer.run(SET)
        trail = @store.audit_trail

        # One claim, then three pushes, in execution order.
        assert_equal "claim_due", trail.first[:command]
        pushes = @store.commands_named("push_to_queue")
        assert_equal %w[jid-before jid-missing jid-ok], pushes.map { |c| c[:args].last }

        failed = pushes.find { |c| c[:args].last == "jid-before" }
        timed_out = pushes.find { |c| c[:args].last == "jid-missing" }
        succeeded = pushes.find { |c| c[:args].last == "jid-ok" }

        refute_nil failed[:error]
        refute_nil timed_out[:error]
        assert_nil succeeded[:error]
        assert_equal true, succeeded[:result][:receipt]
      end

      def test_reconcile_resolves_missing_receipt_without_duplicate
        seed_due_jobs
        @store.inject_fault("jid-missing", :after_write)
        @enqueuer.run(SET)

        # The missing-receipt job is the only unknown.
        assert_equal %w[jid-missing], @enqueuer.maybe_in_queue

        @enqueuer.reconcile(SET)

        missing = @enqueuer.journal.fetch("jid-missing")
        assert_equal State::RECONCILED_PRESENT, missing.state
        # Probing found it in the queue, so no duplicate entry was created.
        assert_equal %w[jid-missing], @store.queue_jids("beta")

        # The pre-write failure is also retried by reconcile and now settles.
        before = @enqueuer.journal.fetch("jid-before")
        assert_equal State::SETTLED, before.state
        assert_equal %w[jid-before], @store.queue_jids("alpha")
      end

      def test_reconcile_retries_job_absent_from_target_queue
        @store.schedule(SET, job("jid-lost", "delta", 9), NOW - 5)
        @store.inject_fault("jid-lost", :before_write)
        @enqueuer.run(SET)
        assert_equal State::FAILED_BEFORE_WRITE, @enqueuer.journal.fetch("jid-lost").state
        assert_equal 0, @store.queue_size("delta")

        @enqueuer.reconcile(SET)
        entry = @enqueuer.journal.fetch("jid-lost")

        assert_equal State::SETTLED, entry.state
        assert_equal %w[jid-lost], @store.queue_jids("delta")
        assert_includes entry.transitions.map(&:state), State::PLANNED
      end

      def test_reconcile_re_enqueues_when_timed_out_write_never_landed
        # Simulate the dangerous half of an ambiguous timeout: the write raised
        # after the boundary but the job is, in fact, absent from the queue.
        @store.schedule(SET, job("jid-ghost", "delta", 9), NOW - 5)
        @store.inject_fault("jid-ghost", :after_write)
        @enqueuer.run(SET)
        entry = @enqueuer.journal.fetch("jid-ghost")
        assert_equal State::RECEIPT_MISSING, entry.state

        # Remove the job to model a write that never actually landed.
        @store.force_remove("delta", entry.member_json)

        @enqueuer.reconcile(SET)
        entry = @enqueuer.journal.fetch("jid-ghost")

        assert_includes entry.transitions.map(&:state), State::RECONCILED_ABSENT
        assert_equal State::SETTLED, entry.state
        assert_equal %w[jid-ghost], @store.queue_jids("delta")
      end

      def test_middleware_can_halt_a_job_before_the_write
        @store.schedule(SET, job("jid-halted", "epsilon", :stop), NOW - 1)
        @enqueuer.run(SET)

        entry = @enqueuer.journal.fetch("jid-halted")
        assert_equal State::HALTED, entry.state
        assert_equal 0, @store.queue_size("epsilon")
        # A halted job is not retried by reconciliation.
        assert_empty @enqueuer.reconcile(SET)
        assert_equal 0, @store.queue_size("epsilon")
      end

      def test_report_renders_locally_diagnosable_evidence
        seed_due_jobs
        @store.inject_fault("jid-before", :before_write)
        @store.inject_fault("jid-missing", :after_write)
        @enqueuer.run(SET)

        report = @enqueuer.journal.report
        assert_includes report, "jid=jid-before"
        assert_includes report, State::FAILED_BEFORE_WRITE
        assert_includes report, "jid=jid-missing"
        assert_includes report, State::RECEIPT_MISSING
        assert_includes report, "jid=jid-ok"
        assert_includes report, State::SETTLED
      end
    end
  end
end
