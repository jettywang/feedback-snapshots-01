module SemanticLogger
  # Online replacement of one named appender (a "route", for example the alert exit named
  # `alerts`) with a new instance, while every other appender keeps receiving events.
  #
  # The protocol is built on the pipeline's real ordering and lifecycle events:
  #
  # 1. The boundary is the point where an event enters the processing chain, not the time a
  #    destination acknowledgement arrives. Every `Log` is stamped with a process-monotonic
  #    `handover_entry_seq` and timestamp in `Processor#log` (the single entry of the shared
  #    chain; `SyncProcessor#log` in synchronous mode). The switch commits its cut as a fence
  #    command inside that same ordered chain queue, so every event ahead of the fence has
  #    already been fanned out to the old generation and every event behind it is fanned to the
  #    new generation.
  # 2. Preparation of the candidate runs before any registry change. A failure leaves the old
  #    exit as the active owner; the candidate is never registered and receives nothing.
  # 3. The cut swaps the route's generation on the chain worker between events, then the old
  #    proxy is removed and closed through the existing `SemanticLogger.remove_appender` path,
  #    which drains the old exit's queue and waits for its close confirmation.
  # 4. Each event ticket is bound to exactly one generation (exit instance). A receipt, including
  #    a late result from the old exit after the switch, can settle only a ticket bound to that
  #    same instance. A receipt for an event the instance never received is recorded as a
  #    stray result and cannot touch the new generation's ticket.
  # 5. A log written from an old exit's close callback enters the chain after the cut, so it is
  #    routed to the currently active (new) exit through the ordinary appender list.
  # 6. Tickets without a receipt from their owning generation stay queryable through
  #    `Ledger#unacked` / `Switch#unacked`; they are never assumed delivered.
  # 7. Filters and levels are untouched: routing still goes through `Appenders#log` and each
  #    appender's `#should_log?`, so per-appender level and filter behaviour applies exactly as
  #    without a switch.
  #
  # The receipt side is optional for real appenders: an appender that does not speak the
  # protocol simply has no tickets. `Handover::MemoryExit` is the reference in-memory exit used
  # by the acceptance test and the runnable example.
  module Handover
    class HandoverError < StandardError; end

    # Process-wide monotonic sequence assigned to each event at its actual entry into the
    # shared processing chain. The increment is lock-free on purpose: `Processor#log` and
    # `SyncProcessor#log` can run inside a signal trap, where a Mutex cannot be locked (the
    # pipeline's own queue hand-off is trap-safe for the same reason). The fence order in the
    # ordered chain, not the counter alone, is the authoritative boundary; the sequence is the
    # per-event entry evidence.
    @entry_sequence = 0

    # Stamp a `Log` at the chain entry. Called from `Processor#log` and `SyncProcessor#log`
    # before the event is queued. Returns the assigned sequence.
    def self.record_chain_entry(log)
      sequence = (@entry_sequence += 1)
      log.handover_entry_seq  = sequence
      log.handover_entry_at   = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      log.handover_entry_wall = Time.now
      sequence
    end

    def self.entry_sequence
      @entry_sequence
    end

    # Build a switch for one logical route.
    def self.switch(name, **options)
      Switch.new(name: name, **options)
    end
  end
end

require_relative "handover/generation"
require_relative "handover/boundary"
require_relative "handover/outcome"
require_relative "handover/ledger"
require_relative "handover/switch"
require_relative "handover/memory_exit"
