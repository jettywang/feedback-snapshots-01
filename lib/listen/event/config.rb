# frozen_string_literal: true

module Listen
  module Event
    class Config
      attr_reader :listener, :event_queue, :min_delay_between_events

      def initialize(
        listener,
        event_queue,
        queue_optimizer,
        wait_for_delay,
        audit_block: nil,
        adapter_name: nil,
        root: nil,
        &block
      )
        @listener = listener
        @event_queue = event_queue
        @queue_optimizer = queue_optimizer
        @min_delay_between_events = wait_for_delay
        @block = block
        @audit_block = audit_block
        @adapter_name = adapter_name
        @root = root
      end

      attr_reader :adapter_name, :root

      def sleep(seconds)
        Kernel.sleep(seconds)
      end

      def call(*args)
        @block&.call(*args)
      end

      def callable?
        @block
      end

      # @return [Boolean] whether an audit callback wants the evidence behind
      #   each deduplicated batch
      def auditable?
        !@audit_block.nil?
      end

      def call_audit(*args)
        @audit_block&.call(*args)
      end

      def optimize_changes(changes)
        @queue_optimizer.smoosh_changes(changes)
      end

      # Merges the changes and also produces the audit facts explaining the
      # resulting change lists.
      #
      # @return [Array(Hash, Listen::Audit)]
      def optimize_changes_with_audit(changes, audit)
        @queue_optimizer.smoosh_changes_with_audit(changes, audit)
      end
    end
  end
end
