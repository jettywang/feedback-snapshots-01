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
        &block
      )
        @listener = listener
        @event_queue = event_queue
        @queue_optimizer = queue_optimizer
        @min_delay_between_events = wait_for_delay
        @block = block
        @batch_observer = nil
      end

      attr_accessor :batch_observer

      def sleep(seconds)
        Kernel.sleep(seconds)
      end

      def call(*args)
        @block&.call(*args)
      end

      def callable?
        @block
      end

      def optimize_changes(changes)
        @queue_optimizer.smoosh_changes(changes)
      end

      # Metadata for an optional audit observer. It never changes the public
      # three-array callback; it only says which root and generation the
      # delivered batch came from.
      def observe_batch(changes, result)
        return unless @batch_observer

        sources = changes.each_with_object([]) do |change, list|
          next unless change.is_a?(Array)

          _type, _change, dir, _path, options = *change
          generation = options.is_a?(Hash) ? options[:generation] : nil
          list << [dir.to_s, generation]
        end.uniq

        @batch_observer.call(
          modified: result[0],
          added: result[1],
          removed: result[2],
          sources: sources.map { |root, generation| { root: root, generation: generation } }
        )
      end
    end
  end
end
