# frozen_string_literal: true

module Listen
  module Forensics
    # Tracks how much of a single batch has been persisted. One record belongs
    # to exactly one batch id; later batches get their own record.
    class Record
      attr_reader :batch_id, :total, :written, :error

      def initialize(batch_id, total)
        @batch_id = batch_id
        @total = total
        @written = 0
        @error = nil
        @acknowledged = false
      end

      def advance(count = 1)
        @written += count
        @written = @total if @written > @total
        self
      end

      def fail(error)
        @error = error
        self
      end

      # Clears a previous failure when the batch is retried. Progress already
      # written is kept; only the error marker is removed.
      def recover
        @error = nil
        self
      end

      def acknowledge
        @acknowledged = true
        self
      end

      def acknowledged?
        @acknowledged
      end

      def complete?
        @written >= @total
      end

      def pending
        @total - @written
      end

      def state
        return :acknowledged if @acknowledged
        return :failed if @error
        return :complete if complete?

        :partial
      end
    end
  end
end
