# frozen_string_literal: true

require "sidekiq/fetch"

module Sidekiq
  # FairFetch is an opt-in {BasicFetch} that gives every configured queue a
  # deterministic, weighted turn at the *front* of each BRPOP command.
  #
  # Why this exists: Redis' `BRPOP key ...` returns from the first key in the
  # command list that currently contains an element. In strict mode the queue
  # order is fixed, so a continuously non-empty heavy queue listed first wins
  # every fetch and a light queue behind it is starved while the heavy load
  # lasts. The default weighted/random fetch shuffles the expanded queue list
  # on every call and then de-duplicates it, which is statistically fair but
  # has no bounded interval between a queue reaching the front.
  #
  # FairFetch keeps a thread-safe weighted round-robin cursor over the
  # expanded queue slots produced by {Capsule#queues=} (repeated names encode
  # weights). Each fetch advances the cursor by one slot, so a queue with
  # weight `w` out of `total` reaches the front at least once every `total`
  # fetch commands (bounded starvation) while the remaining keys follow in a
  # stable unique order. All processor threads of a capsule share the single
  # memoized fetcher instance, so the cursor is shared and the rotation is
  # coherent across threads.
  #
  # For latency-critical light queues under long heavy jobs, queue ordering
  # alone is not enough: processor threads busy inside long heavy performs
  # cannot fetch. Deploy {Sidekiq::Cutover::Topology.configure_isolated} to
  # give the light queue its own capsule/threads; use FairFetch when several
  # queue classes must share one capsule and a bounded cross-queue policy is
  # required.
  #
  # Enable globally for every capsule:
  #
  #   require "sidekiq/fair_fetch"
  #   Sidekiq.default_configuration[:fetch_class] = Sidekiq::FairFetch
  #
  # Or instantiate directly in tests/custom wiring. Strict capsules (all
  # weights zero) keep their exact configured order.
  class FairFetch < BasicFetch
    def initialize(capsule)
      super
      @rotation_lock = Mutex.new
      @cursor = 0
      # `@queues` already contains the expanded, prefixed slots, e.g.
      # ["queue:heavy", "queue:heavy", "queue:light"] for `heavy,2 light,1`.
      @weighted_slots = @queues.dup
      @unique_keys = @weighted_slots.uniq
    end

    # The BRPOP key list for this fetch. The front key rotates through the
    # weighted slots; the rest are the unique keys in stable order.
    def queues_cmd
      return @queues.dup if @strictly_ordered_queues

      @rotation_lock.synchronize do
        front = @weighted_slots[@cursor % @weighted_slots.size]
        @cursor += 1
        [front, *@unique_keys.reject { |key| key == front }]
      end
    end

    # Number of fetch commands issued through the rotation (tests/diagnostics).
    def rotation_cursor
      @rotation_lock.synchronize { @cursor }
    end

    def reset_rotation!
      @rotation_lock.synchronize { @cursor = 0 }
    end
  end
end
