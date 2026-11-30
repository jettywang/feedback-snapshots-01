# frozen_string_literal: true

require 'listen/forensics/batch'
require 'listen/forensics/receipt'
require 'listen/forensics/errors'
require 'listen/forensics/memory_archiver'

module Listen
  module Forensics
    # Wraps an archiver behind the conventional `call(modified, added, removed)`
    # callback shape while keeping a stable identity per delivery.
    #
    # Every delivery gets a batch id. A redelivery reuses the same id, so the
    # archiver can resume the known batch and a later delivery is never booked
    # against a previous one. Callers use the returned Receipt to acknowledge
    # only fully handled batches.
    class Callback
      def initialize(archiver, id_generator: nil)
        @archiver = archiver
        @id_generator = id_generator || default_id_generator
      end

      # Traditional callback entry point: three arrays of changed paths.
      # Returns a Receipt describing the batch after the write attempt.
      def call(modified = [], added = [], removed = [])
        batch_id = @id_generator.call
        deliver(batch_id, modified: modified, added: added, removed: removed)
      end

      # Redeliver a batch under a known identity (for example after an
      # ArchiveError). Passing the same id resumes the previous attempt.
      def redeliver(batch_id, modified: [], added: [], removed: [])
        deliver(batch_id, modified: modified, added: added, removed: removed)
      end

      def acknowledge(batch_id)
        @archiver.acknowledge(batch_id)
      end

      # Adapter for code expecting a plain callback block.
      def to_proc
        proc { |modified, added, removed| call(modified, added, removed) }
      end

      private

      def deliver(batch_id, **changes)
        batch = Batch.new(batch_id, **changes)
        begin
          @archiver.archive(batch)
        rescue ArchiveError
          # The partial write is kept on the archiver's record; the Receipt
          # below reports it so the caller can decide when to redeliver.
        end
        record = @archiver.record(batch_id)
        Receipt.new(
          batch_id,
          written: record.written,
          total: record.total,
          archived: record.complete?
        )
      end

      def default_id_generator
        counter = 0
        mutex = Mutex.new
        proc do
          mutex.synchronize { counter += 1 }
          "batch-#{counter}"
        end
      end
    end
  end
end
