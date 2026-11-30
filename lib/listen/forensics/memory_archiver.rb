# frozen_string_literal: true

require 'listen/forensics/errors'
require 'listen/forensics/record'

module Listen
  module Forensics
    # An in-memory archiver that can be told to fail halfway through a batch.
    #
    # On failure the entries already written stay in place and the batch keeps
    # its own record and id. Redelivering the same batch resumes from the first
    # unwritten entry instead of duplicating what is already there.
    class MemoryArchiver
      def initialize
        @storage = []
        @records = {}
        @failures_remaining = 0
        @fail_after = 0
      end

      # The entries archived so far, in write order.
      attr_reader :storage

      def fail_once(after:)
        @failures_remaining = 1
        @fail_after = after
        self
      end

      def stop_failing
        @failures_remaining = 0
        self
      end

      def archive(batch)
        record = record_for(batch)
        return record if record.acknowledged?

        record.recover
        batch.entries.drop(record.written).each do |entry|
          if failing_now?(record)
            error = ArchiveError.new(
              "simulated write failure after #{record.written} entries",
              batch.id,
              record.written,
              batch.size
            )
            record.fail(error)
            raise error
          end

          @storage << entry
          record.advance
        end

        record
      end

      def acknowledge(batch_id)
        record = fetch_record(batch_id)
        raise IncompleteBatch.new(batch_id, record.written, record.total) unless record.complete?

        record.acknowledge
      end

      def record_for(batch)
        existing = @records[batch.id]
        if existing && existing.total != batch.size
          raise BatchMismatch, batch.id
        end

        existing || (@records[batch.id] = Record.new(batch.id, batch.size))
      end

      def record(batch_id)
        fetch_record(batch_id)
      end

      def records
        @records.dup
      end

      def state(batch_id)
        fetch_record(batch_id).state
      end

      def written?(entry)
        @storage.include?(entry)
      end

      private

      def failing_now?(record)
        return false unless @failures_remaining.positive?
        return false unless record.written == @fail_after

        @failures_remaining -= 1
        true
      end

      def fetch_record(batch_id)
        @records.fetch(batch_id) do
          raise Error, "unknown batch #{batch_id.inspect}"
        end
      end
    end
  end
end
