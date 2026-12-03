# frozen_string_literal: true

module Sidekiq
  module ScheduledEnqueue
    # Lifecycle states recorded in the claim journal for every job the
    # scheduler touches. The states deliberately distinguish a job whose
    # write result is unknown (a timeout after the write was issued) from a
    # job known to be in the target queue, so an on-call engineer can decide
    # which jobs need a fresh attempt and which must only be reconciled.
    module State
      # The job was due and reserved from the scheduled set in claim order,
      # but no enqueue attempt has run yet.
      PLANNED = "planned"

      # The write to the target queue was issued. We have not observed a
      # definitive result: the job may already be in the queue or the write
      # may have been lost. A retry is safe because the store dedupes by jid.
      ENQUEUED = "enqueued"

      # The store acknowledged the write and the job is confirmed present in
      # its target queue.
      CONFIRMED = "confirmed"

      # The job never reached the write boundary (a failure before or inside
      # client middleware). It is still in the scheduled set and needs a
      # fresh attempt.
      FAILED_BEFORE_WRITE = "failed_before_write"

      # The write was issued but no receipt came back. The result must be
      # reconciled against the target queue before any further decision.
      RECEIPT_MISSING = "receipt_missing"

      # A reconciliation probe confirmed the job is present in the target
      # queue, so no duplicate enqueue is needed.
      RECONCILED_PRESENT = "reconciled_present"

      # A reconciliation probe confirmed the job is absent from the target
      # queue, so a fresh enqueue attempt is required.
      RECONCILED_ABSENT = "reconciled_absent"

      # Client middleware deliberately stopped the job, so it was never
      # written and must not be retried.
      HALTED = "halted"

      # The job was removed from the scheduled set and confirmed enqueued;
      # its journal entry is now closed.
      SETTLED = "settled"

      def self.all
        constants(false).map { |name| const_get(name) }.freeze
      end
    end
  end
end
