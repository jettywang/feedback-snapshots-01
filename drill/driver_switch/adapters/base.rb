# frozen_string_literal: true

module DriverSwitch
  module Adapters
    # Common contract for the two stub drivers. Both return Batch objects so
    # the ledger can compare them on identical fields regardless of driver.
    #
    # A Batch answers the three visibility questions:
    #   * driver identity   -> Batch#driver
    #   * scan integrity    -> Batch#complete? (planned vs observed)
    #   * old-batch cover   -> Batch#watermark (mtime of newest event seen)
    class Base
      attr_reader :name, :source, :clock

      def initialize(name:, source:, clock:)
        @name = name
        @source = source
        @clock = clock
        @cursors = Hash.new(0)
      end

      # Identity string persisted with every batch, so a reader never has to
      # infer which driver produced evidence.
      def driver
        raise NotImplementedError
      end

      def native?
        false
      end

      def polling?
        false
      end

      def cursor(dir)
        @cursors[dir]
      end

      def restore_cursors(cursors)
        @cursors.merge!(cursors.transform_keys(&:to_s))
      end

      def cursors
        @cursors.dup
      end

      private

      def build_batch(dir:, events:, planned:, complete:, reason:, degraded: false)
        observed = events.map { |event| event[:rel] }.uniq.size
        watermark = events.map { |event| event[:time] }.max || 0
        Batch.new(
          dir: dir,
          driver: driver,
          at: clock.now,
          watermark: watermark,
          observed_files: observed,
          planned_files: planned,
          complete: complete,
          degraded: degraded,
          reason: reason,
          events: events
        )
      end
    end
  end
end
