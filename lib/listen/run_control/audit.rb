# frozen_string_literal: true

require 'set'

module Listen
  module RunControl
    # Append-only audit trail. Every entry is timestamped by the fake clock and
    # names the rule generation / batch involved, so an operator can reconstruct
    # why an event was admitted, drained, dropped or rejected after the fact.
    class Audit
      attr_reader :entries

      def initialize(clock)
        @clock = clock
        @entries = []
      end

      def record_ingest(event)
        add(:ingest,
            checkpoint: :A,
            generation: event.generation,
            batch: event.batch_id,
            event: event.label)
      end

      def record_reject(type, change, relative_path, generation)
        add(:reject,
            checkpoint: :A,
            generation: generation.number,
            batch: "batch-g#{generation.number}",
            event: "#{change}:#{relative_path}",
            reason: "not matched by include list of #{generation.id}")
      end

      def record_rule_switch(old_gen, new_gen, mode, parked_batches)
        add(:rule_switch,
            from: old_gen.id,
            to: new_gen.id,
            mode: mode,
            includes: new_gen.includes,
            parked_batches: parked_batches)
      end

      def record_pause(generation, affected_batches)
        add(:emergency_pause,
            checkpoint: :B,
            generation: generation.number,
            affected_batches: affected_batches)
      end

      def record_resume(generation, purged_events)
        add(:resume,
            generation: generation.number,
            purged_batches: purged_events.map(&:batch_id).uniq,
            purged_events: purged_events.map(&:label))
      end

      def record_publish(event)
        add(:publish,
            checkpoint: :B,
            generation: event.generation,
            batch: event.batch_id,
            event: event.label)
      end

      def record_drop(event, reason)
        add(:drop,
            checkpoint: :B,
            generation: event.generation,
            batch: event.batch_id,
            event: event.label,
            reason: reason)
      end

      def published_labels
        @entries.select { |entry| entry[:kind] == :publish }.map { |entry| entry[:event] }
      end

      def dropped_labels
        @entries.select { |entry| entry[:kind] == :drop }.map { |entry| entry[:event] }
      end

      private

      def add(kind, payload)
        @entries << payload.merge(kind: kind, at: @clock.now)
      end
    end
  end
end
