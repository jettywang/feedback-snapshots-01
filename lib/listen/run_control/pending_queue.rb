# frozen_string_literal: true

module Listen
  module RunControl
    # A deterministic, in-memory FIFO of events that have passed checkpoint A
    # but not yet reached checkpoint B. It deliberately uses an Array instead of
    # a blocking ::Queue so the demo can inspect and park events between the two
    # checkpoints without any real thread scheduling.
    class PendingQueue
      def initialize
        @events = []
      end

      def push(event)
        @events << event
        self
      end

      def pop_all
        events = @events
        @events = []
        events
      end

      def empty?
        @events.empty?
      end

      def size
        @events.size
      end

      # Distinct batch ids currently parked in the queue, in arrival order.
      def batches
        @events.map(&:batch_id).uniq
      end

      # Removes every event belonging to the given batches and returns them.
      # Used when an emergency pause is lifted so quarantined batches can never
      # leak into a public callback.
      def remove_batches(batch_ids)
        rejected, kept = @events.partition { |event| batch_ids.include?(event.batch_id) }
        @events = kept
        rejected
      end
    end
  end
end
