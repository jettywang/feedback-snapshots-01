# frozen_string_literal: true

module Zip
  # A record of the entries a caller actually consumed from a
  # Zip::InputStream.
  #
  # A summary only describes entries that the stream really opened. It is
  # updated from the caller's reads, not from the central directory or by
  # reading ahead, and it never contains entry data. This makes it suitable
  # for sharing with someone who only needs to know which entries were read
  # in full and which were left part way through.
  #
  # Pass the same summary to one or more streams via the `summary:` keyword
  # to collect results in one place. Query #to_h for a plain snapshot that
  # can be handed to another process or written to a report.
  class ReadSummary
    # A frozen snapshot of one entry's consumption.
    class Entry
      # The entry's name, as recorded in the archive metadata.
      attr_reader :name

      # One of `:reading`, `:complete`, `:stopped` or `:failed`.
      attr_reader :status

      # The number of bytes actually delivered to the caller for this entry.
      attr_reader :bytes_consumed

      # A category describing why the entry failed, or `nil`. This is never
      # an exception message and never contains entry data.
      attr_reader :failure

      def initialize(name, status, bytes_consumed, failure)
        @name = name.dup.freeze
        @status = status
        @bytes_consumed = bytes_consumed
        @failure = failure&.dup&.freeze
        freeze
      end

      # Whether the caller read this entry to its end.
      def complete?
        @status == :complete
      end

      # Whether the caller stopped before reaching the end of this entry.
      def stopped?
        @status == :stopped
      end

      # Whether reading this entry raised an error.
      def failed?
        @status == :failed
      end

      # Whether this entry is currently being read.
      def reading?
        @status == :reading
      end

      # A plain hash representation, safe to include in external output.
      def to_h
        hash = { name: @name, status: @status, bytes_consumed: @bytes_consumed }
        hash[:failure] = @failure if @failure
        hash
      end
    end

    # Internal mutable state. Public readers return Entry snapshots.
    class Record # :nodoc:
      attr_reader :name
      attr_accessor :status, :bytes_consumed, :failure

      def initialize(name)
        @name = name.dup.freeze
        @status = :reading
        @bytes_consumed = 0
        @failure = nil
      end
    end

    def initialize
      @records = []
    end

    # Starts recording an entry that the stream has opened. Returns an
    # opaque record used by InputStream; callers should use #entries.
    def start_entry(name) # :nodoc:
      record = Record.new(name)
      @records << record
      record
    end

    # Restarts an entry after the caller rewinds the stream. The prior
    # consumption no longer describes the entry's current position.
    def restart_entry(record) # :nodoc:
      record.status = :reading
      record.bytes_consumed = 0
      record.failure = nil
      record
    end

    # Adds bytes actually delivered to the caller. Bytes that were only
    # buffered internally are not counted.
    def record_bytes(record, bytes) # :nodoc:
      return if record.nil? || bytes.nil? || bytes.zero?

      record.bytes_consumed += bytes
    end

    def mark_complete(record) # :nodoc:
      record.status = :complete if record && record.status == :reading
    end

    def mark_stopped(record) # :nodoc:
      record.status = :stopped if record && record.status == :reading
    end

    def mark_failed(record, category) # :nodoc:
      return if record.nil? || record.status == :complete

      record.status = :failed
      record.failure ||= category
    end

    # Frozen snapshots of every entry the stream opened, in the order they
    # were opened.
    def entries
      @records.map do |record|
        Entry.new(record.name, record.status, record.bytes_consumed, record.failure)
      end
    end

    # The entries that were read to completion.
    def completed_entries
      entries.select(&:complete?)
    end

    # The entries the caller left before they were finished.
    def stopped_entries
      entries.select(&:stopped?)
    end

    # The entries whose reads raised an error.
    def failed_entries
      entries.select(&:failed?)
    end

    # The total number of bytes actually delivered to the caller across all
    # entries in this summary.
    def bytes_consumed
      @records.sum(&:bytes_consumed)
    end

    # Whether at least one entry was recorded and every recorded entry was
    # read to completion.
    def all_complete?
      !@records.empty? && @records.all? { |record| record.status == :complete }
    end

    # Whether no entries have been recorded yet.
    def empty?
      @records.empty?
    end

    # A plain, shareable snapshot. It contains only entry names, states and
    # actual byte counts: no entry data and no exception messages.
    def to_h
      snapshot = entries
      {
        entries:        snapshot.map(&:to_h),
        completed:      snapshot.count(&:complete?),
        stopped:        snapshot.count(&:stopped?),
        failed:         snapshot.count(&:failed?),
        bytes_consumed: snapshot.sum(&:bytes_consumed)
      }
    end
  end
end
