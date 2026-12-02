# frozen_string_literal: true

module Zip
  # An optional record of the entries written while creating or updating an
  # archive. Recording is off by default. Enable it with
  # `Zip::File.open(..., record_changes: true)` or by passing a `ChangeLog`
  # to `Zip::OutputStream`.
  #
  # Each `Change` describes either an entry whose original compressed bytes
  # were copied verbatim from a source archive (`:reused`), or an entry that
  # was (re)compressed while writing (`:reencoded`). For reused entries the
  # source archive and the source and destination ranges of the compressed
  # data are available; for re-encoded entries only the bytes actually
  # written to the destination are recorded.
  #
  # ```
  # log = Zip::ChangeLog.new
  # Zip::File.open('archive.zip', change_log: log) do |zip|
  #   zip.comment = 'A new comment'
  # end
  # log.reused.each do |change|
  #   puts "#{change.name} came from #{change.source_archive}"
  # end
  # ```
  class ChangeLog
    include Enumerable

    # A single entry write recorded by a {ChangeLog}.
    class Change
      attr_reader :name, :action, :source_archive, :source_offset, :source_length,
                  :destination_archive, :destination_offset, :destination_length,
                  :crc, :size, :compressed_size, :compression_method

      # The source of this change's compressed bytes, when they were reused
      # from another archive.
      Source = Struct.new(:archive, :offset, :length, keyword_init: true) do
        def range
          offset...(offset + length)
        end
      end

      # The destination of this change's compressed bytes in the archive
      # being written.
      Destination = Struct.new(:archive, :offset, :length, keyword_init: true) do
        def range
          offset...(offset + length)
        end
      end

      def initialize(name:, action:, crc:, size:, compressed_size:, compression_method:,
                     source_archive: nil, source_offset: nil, source_length: nil,
                     destination_archive: nil, destination_offset: nil, destination_length: nil)
        unless [:reused, :reencoded].include?(action)
          raise ArgumentError, "unknown change action: #{action.inspect}"
        end

        @name                = name
        @action              = action
        @source_archive      = source_archive
        @source_offset       = source_offset
        @source_length       = source_length
        @destination_archive = destination_archive
        @destination_offset  = destination_offset
        @destination_length  = destination_length
        @crc                 = crc
        @size                = size
        @compressed_size     = compressed_size
        @compression_method  = compression_method

        freeze
      end

      # Was this entry's compressed data copied verbatim from the source
      # archive?
      def reused?
        @action == :reused
      end

      alias raw? reused?
      alias raw_copy? reused?

      # Was this entry compressed while writing to the destination archive?
      def reencoded?
        @action == :reencoded
      end

      alias recompressed? reencoded?

      # The action as a Symbol: `:reused` or `:reencoded`.
      alias kind action

      # The uncompressed size of the entry.
      alias uncompressed_size size

      # The archive identity and byte range of the copied compressed data in
      # the source archive, or `nil` for a re-encoded entry.
      def source
        return nil if @source_archive.nil? && @source_offset.nil?

        Source.new(archive: @source_archive, offset: @source_offset, length: @source_length)
      end

      # The archive identity and byte range of the compressed data written to
      # the destination archive.
      def destination
        Destination.new(archive: @destination_archive, offset: @destination_offset,
                        length: @destination_length)
      end

      # The byte range of the copied compressed data in the source archive,
      # or `nil` for a re-encoded entry.
      def source_range
        range(@source_offset, @source_length)
      end

      alias source_compressed_range source_range

      # The byte range of the compressed data written to the destination
      # archive. For a reused entry this is where the copied bytes landed;
      # for a re-encoded entry it covers the bytes actually written.
      def destination_range
        range(@destination_offset, @destination_length)
      end

      alias destination_compressed_range destination_range
      alias output_range destination_range

      alias source_zipfile source_archive

      def to_h
        {
          name:                name,
          action:              action,
          reused:              reused?,
          source_archive:      source_archive,
          source_offset:       source_offset,
          source_length:       source_length,
          source_range:        source_range,
          source:              source,
          destination_archive: destination_archive,
          destination_offset:  destination_offset,
          destination_length:  destination_length,
          destination_range:   destination_range,
          destination:         destination,
          crc:                 crc,
          size:                size,
          uncompressed_size:   size,
          compressed_size:     compressed_size,
          compression_method:  compression_method
        }
      end

      def [](key)
        to_h[key]
      end

      def fetch(key, *args, &block)
        to_h.fetch(key, *args, &block)
      end

      private

      def range(offset, length)
        return nil if offset.nil?
        return offset...offset if length.nil?

        offset...(offset + length)
      end
    end

    attr_reader :entries

    def initialize
      @entries = []
    end

    def add(change)
      @entries << change
      self
    end

    def <<(change)
      add(change)
    end

    def each(&block)
      @entries.each(&block)
    end

    def size
      @entries.size
    end

    alias length size

    def empty?
      @entries.empty?
    end

    def clear
      @entries.clear
      self
    end

    def [](index)
      @entries[index]
    end

    def first
      @entries.first
    end

    def last
      @entries.last
    end

    def to_a
      @entries.dup
    end

    # Every change whose original compressed bytes were reused.
    def reused
      @entries.select(&:reused?)
    end

    alias reused_entries reused
    alias raw_copies reused

    # Every change whose entry was compressed while writing.
    def reencoded
      @entries.select(&:reencoded?)
    end

    alias reencoded_entries reencoded
    alias recompressed_entries reencoded

    # Changes for entries matching +name+, for archives that allowed duplicate
    # entry names.
    def by_name(name)
      @entries.select { |change| change.name == name }
    end

    def to_h
      @entries.map(&:to_h)
    end
  end
end
