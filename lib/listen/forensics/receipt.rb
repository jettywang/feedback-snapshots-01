# frozen_string_literal: true

module Listen
  module Forensics
    # What a caller gets back from a delivery, letting it explicitly confirm
    # which entries were handled and whether the batch still has work left.
    class Receipt
      attr_reader :batch_id, :written, :total, :archived

      def initialize(batch_id, written:, total:, archived:)
        @batch_id = batch_id
        @written = written
        @total = total
        @archived = archived
      end

      def complete?
        @written >= @total
      end

      def pending
        @total - @written
      end
    end
  end
end
