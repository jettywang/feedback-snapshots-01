# frozen_string_literal: true

module Listen
  module RunControl
    # Checkpoint A: admission / ingestion.
    #
    # This is the same boundary Listen::Change#invalidate crosses when it asks
    # the Silencer whether a path is silenced before queueing it. Here an event
    # is judged against the *current* RuleBook generation, stamped with that
    # generation, and placed on the pending queue. Events that do not match the
    # include list are rejected and recorded, never reaching the queue.
    class IngestGate
      def initialize(rule_book, queue, clock, audit)
        @rule_book = rule_book
        @queue = queue
        @clock = clock
        @audit = audit
      end

      def ingest(type, change, relative_path)
        gen = @rule_book.current
        unless gen.accept?(relative_path, type)
          @audit.record_reject(type, change, relative_path, gen)
          return nil
        end

        event = Event.new(type, change, relative_path, gen.number, @clock.now)
        @queue.push(event)
        @audit.record_ingest(event)
        event
      end
    end
  end
end
