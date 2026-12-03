# frozen_string_literal: true

require "sidekiq"
require "sidekiq/scheduled_enqueue/state"
require "sidekiq/scheduled_enqueue/fake_store"
require "sidekiq/scheduled_enqueue/journal"
require "sidekiq/scheduled_enqueue/enqueuer"

module Sidekiq
  # Sidekiq::ScheduledEnqueue is a self-contained, storage-agnostic model of
  # the scheduler's "due job -> ready queue" handoff. It exists to make the
  # ambiguous timeout window diagnosable.
  #
  # When a scheduled job is due it is claimed from the scheduled set and the
  # handoff crosses three boundaries:
  #
  #   1. planned dequeue (the job leaves the scheduled set in claim order)
  #   2. the client middleware chain (which may stop the job)
  #   3. the queue write (which may time out after landing)
  #
  # A Journal records each job id, its claim position and every state
  # transition, so an on-call engineer can tell apart:
  #
  #   * jobs still effectively planned (failed before the write)
  #   * jobs that may already be in the target queue (write issued, no receipt)
  #   * jobs confirmed enqueued
  #
  # Enqueuer#reconcile resolves the unknowns by probing the store and only
  # re-enqueues jobs proven absent from their target queue, giving at-least-once
  # delivery without duplicates. Sidekiq::ScheduledEnqueue::FakeStore is an
  # in-memory double used to demonstrate every boundary without real I/O.
  module ScheduledEnqueue
    def self.build(store: FakeStore.new, middleware: nil, now: -> { Time.now.to_f })
      Enqueuer.new(store: store, middleware: middleware, now: now)
    end
  end
end
