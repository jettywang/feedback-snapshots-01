# frozen_string_literal: true

require 'listen/error'

module Listen
  module Forensics
    # Base error for the forensic callback / archiver contract.
    class Error < Listen::Error; end

    # Raised when an archiver cannot write a whole batch. The batch stays
    # identifiable through its id and keeps its partial progress so it can be
    # redelivered with the same identity.
    class ArchiveError < Error
      attr_reader :batch_id, :written, :total

      def initialize(message, batch_id, written, total)
        @batch_id = batch_id
        @written = written
        @total = total
        super(message)
      end
    end

    # Raised when a redelivery reuses a batch id but carries different changes,
    # which would make the recorded progress ambiguous.
    class BatchMismatch < Error
      attr_reader :batch_id

      def initialize(batch_id)
        @batch_id = batch_id
        super("Batch #{batch_id.inspect} was redelivered with different changes")
      end
    end

    # Raised when a batch is acknowledged before every entry is archived.
    class IncompleteBatch < Error
      attr_reader :batch_id, :written, :total

      def initialize(batch_id, written, total)
        @batch_id = batch_id
        @written = written
        @total = total
        super("Batch #{batch_id.inspect} is incomplete (#{written}/#{total} entries written)")
      end
    end
  end
end
