# frozen_string_literal: true

require "sidekiq/middleware/chain"
require "sidekiq/scheduled_enqueue/state"
require "sidekiq/scheduled_enqueue/journal"

module Sidekiq
  module ScheduledEnqueue
    # Orchestrates moving due jobs from a scheduled set onto their target
    # queues, crossing three boundaries in order:
    #
    #   planned dequeue -> client middleware -> queue write
    #
    # Each boundary is reflected in the Journal before/after it runs, so after
    # an occasional timeout the on-call program can answer two questions for
    # every jid:
    #
    #   * might this already be in the target queue? (RECEIPT_MISSING)
    #   * does this need a fresh attempt?          (FAILED_BEFORE_WRITE /
    #                                                RECONCILED_ABSENT)
    #
    # The store is injected (see FakeStore) so the flow runs entirely against
    # fake storage commands in tests.
    class Enqueuer
      attr_reader :journal

      def initialize(store:, middleware: nil, now: -> { Time.now.to_f })
        @store = store
        @chain = middleware || Sidekiq::Middleware::Chain.new
        @now = now
        @journal = Journal.new
      end

      # Claim every due member of +set_name+ in due order and enqueue it.
      # Returns the array of claimed jids in claim order.
      def run(set_name, limit: 100)
        claimed = @store.claim_due(set_name, @now.call, limit: limit)
        claimed.each_with_index do |(member_json, score), index|
          payload = Sidekiq.load_json(member_json)
          @journal.claim(set_name, index, score, member_json)
          attempt(@journal.fetch(payload.fetch("jid")), member_json)
        end
        @journal.jids
      end

      # Re-attempt every job that never reached a confirmed state. Jobs with a
      # missing receipt are reconciled first to avoid duplicates; jobs that
      # failed before the write are retried directly. Returns the touched jids.
      def reconcile(set_name)
        touched = []
        @journal.entries.each do |entry|
          next if entry.state == State::CONFIRMED || entry.state == State::SETTLED ||
                  entry.state == State::HALTED || entry.state == State::RECONCILED_PRESENT

          touched << entry.jid
          if entry.state == State::RECEIPT_MISSING
            reconcile_one(entry)
          else
            retry_one(entry)
          end
        end
        touched
      end

      # Convenience predicates mirroring the three on-call categories.
      def still_planned       = @journal.in_state(State::FAILED_BEFORE_WRITE).map(&:jid)
      def maybe_in_queue      = @journal.pending_reconciliation.map(&:jid)
      def confirmed_enqueued  = (@journal.in_state(State::CONFIRMED) + @journal.in_state(State::SETTLED)).map(&:jid)

      private

      def attempt(entry, member_json)
        payload = Sidekiq.load_json(member_json)
        # Boundary 2: client middleware. A stopped job returns nil and must
        # never be written or retried.
        allowed = @chain.invoke(payload["class"], payload, payload["queue"], nil) { payload }
        if allowed.nil?
          @journal.transition(entry.jid, State::HALTED, "stopped by client middleware")
          return
        end

        write(entry, member_json, payload)
      rescue => ex
        # A failure raised inside middleware happens before the write boundary.
        @journal.record_error(entry.jid, State::FAILED_BEFORE_WRITE, ex)
      end

      def write(entry, member_json, payload)
        # Boundary 3: the queue write. The ENQUEUED marker records that the
        # write command is being issued. A before-write fault raises before the
        # store mutates anything, so it is caught without an ENQUEUED marker;
        # an after-write fault leaves the marker because the store did mutate
        # the target queue even though no receipt comes back.
        @journal.transition(entry.jid, State::ENQUEUED, "write issued to queue #{payload['queue']}")
        receipt = @store.push_to_queue(payload["queue"].to_s, member_json)
        @journal.transition(entry.jid, State::CONFIRMED, "receipt=#{receipt.inspect}")
        @journal.transition(entry.jid, State::SETTLED, "removed from scheduled set and confirmed in queue")
      rescue FakeStore::Fault => ex
        case ex.phase
        when :before_write
          @journal.rewind_issued(entry.jid)
          @journal.record_error(entry.jid, State::FAILED_BEFORE_WRITE, ex)
        when :after_write
          @journal.record_error(entry.jid, State::RECEIPT_MISSING, ex)
        else
          raise
        end
      end

      def reconcile_one(entry)
        present = @store.queued?(entry.queue, entry.member_json)
        if present
          @journal.transition(entry.jid, State::RECONCILED_PRESENT, "found in queue #{entry.queue}; no duplicate enqueue")
        else
          @journal.transition(entry.jid, State::RECONCILED_ABSENT, "absent from queue #{entry.queue}; scheduling fresh attempt")
          retry_one(entry)
        end
      end

      def retry_one(entry)
        payload = Sidekiq.load_json(entry.member_json)
        @store.reschedule(entry.set_name, entry.member_json, entry.score)
        @journal.transition(entry.jid, State::PLANNED, "re-scheduled into #{entry.set_name} for a fresh attempt")
        write(entry, entry.member_json, payload)
      rescue FakeStore::Fault => ex
        case ex.phase
        when :before_write
          @journal.record_error(entry.jid, State::FAILED_BEFORE_WRITE, ex)
        when :after_write
          @journal.record_error(entry.jid, State::RECEIPT_MISSING, ex)
        else
          raise
        end
      end
    end
  end
end
