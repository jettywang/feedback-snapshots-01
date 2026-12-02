# frozen_string_literal: true

##
module Zip
  # InputStream is the basic class for reading zip entries in a
  # zip file. It is possible to create a InputStream object directly,
  # passing the zip file name to the constructor, but more often than not
  # the InputStream will be obtained from a File (perhaps using the
  # ZipFileSystem interface) object for a particular entry in the zip
  # archive.
  #
  # A InputStream inherits IOExtras::AbstractInputStream in order
  # to provide an IO-like interface for reading from a single zip
  # entry. Beyond methods for mimicking an IO-object it contains
  # the method get_next_entry for iterating through the entries of
  # an archive. get_next_entry returns a Entry object that describes
  # the zip entry the InputStream is currently reading from.
  #
  # Example that creates a zip archive with ZipOutputStream and reads it
  # back again with a InputStream.
  #
  #   require 'zip'
  #
  #   Zip::OutputStream.open("my.zip") do |io|
  #
  #     io.put_next_entry("first_entry.txt")
  #     io.write "Hello world!"
  #
  #     io.put_next_entry("adir/first_entry.txt")
  #     io.write "Hello again!"
  #   end
  #
  #
  #   Zip::InputStream.open("my.zip") do |io|
  #
  #     while (entry = io.get_next_entry)
  #       puts "Contents of #{entry.name}: '#{io.read}'"
  #     end
  #   end
  #
  # java.util.zip.ZipInputStream is the original inspiration for this
  # class.
  class InputStream
    CHUNK_SIZE = 32_768 # :nodoc:

    include ::Zip::IOExtras::AbstractInputStream

    # Opens the indicated zip file. An exception is thrown
    # if the specified offset in the specified filename is
    # not a local zip entry header.
    #
    # @param context [String||IO||StringIO] file path or IO/StringIO object
    # @param offset [Integer] offset in the IO/StringIO
    # @param summary [Zip::ReadSummary] an optional summary to which this
    #   stream appends the entries it opens and the bytes it actually
    #   delivers to the caller. Pass a shared summary to collect results
    #   from several streams in one place.
    # This method also accepts the standard IO encoding options:
    # `external_encoding:`, `internal_encoding:` and `encoding:`.
    def initialize(context, offset: 0, decrypter: nil, summary: nil, **opts)
      super(**opts)
      @archive_io = get_io(context, offset)
      @decompressor = ::Zip::NullDecompressor
      @decrypter = decrypter
      @current_entry = nil
      @complete_entry = nil
      @summary = summary || ::Zip::ReadSummary.new
      @summary_record = nil
      @entry_finished = false
    end

    # The Zip::ReadSummary collecting this stream's consumption. Pass a
    # summary to #initialize or #open to share results between streams.
    attr_reader :summary

    # Close this InputStream. If the caller stops before reading the current
    # entry to its end, that entry is recorded as stopped in #summary. All
    # further IO will raise an IOError.
    def close
      finish_entry
      @archive_io.close
    end

    # Returns an Entry object and positions the stream at the beginning of
    # the entry data. It is necessary to call this method on a newly created
    # InputStream before reading from the first entry in the archive.
    # Returns nil when there are no more entries.
    def get_next_entry
      unless @current_entry.nil?
        raise StreamingError, @current_entry if @current_entry.incomplete?

        finish_entry
        @archive_io.seek(@current_entry.next_header_offset, IO::SEEK_SET)
      end

      open_entry
    end

    # Rewinds the stream to the beginning of the current entry.
    def rewind
      return if @current_entry.nil?

      @lineno = 0
      @pos    = 0
      @archive_io.seek(@current_entry.local_header_offset, IO::SEEK_SET)
      open_entry(rewind: true)
    end

    # Modelled after IO#sysread.
    #
    # Reads up to maxlen bytes from the stream; returns a string
    # (either a new string or the given out_string).
    # Its encoding is the unchanged encoding of out_string, if out_string is
    # given; ASCII-8BIT, otherwise. Output contains maxlen bytes from the
    # stream, if available; otherwise contains all available bytes, if any
    # available; otherwise is an empty string.
    #
    # This method should not be used with buffered input stream-reader methods,
    # such as #read, #readline, #gets.
    def sysread(maxlen = nil, out_string = nil)
      # Remove the default value for maxlen for version 4.
      if eof?
        record_consumption(0)
        return (maxlen.nil? || maxlen.zero? ? '' : nil)
      end

      output = produce_input(maxlen)

      result = if out_string.nil?
                 output.force_encoding(@internal_encoding || @external_encoding)
               else
                 encoding = out_string.encoding
                 out_string.replace(output).force_encoding(encoding)
               end

      record_consumption(output.bytesize)
      result
    end

    # Returns the size of the current entry, or `nil` if there isn't one.
    def size
      return if @current_entry.nil?

      @current_entry.size
    end

    class << self
      # Same as #initialize but if a block is passed the opened
      # stream is passed to the block and closed when the block
      # returns.
      def open(filename_or_io, offset: 0, decrypter: nil, summary: nil, **opts)
        zio = new(filename_or_io, offset: offset, decrypter: decrypter, summary: summary, **opts)
        return zio unless block_given?

        begin
          yield zio
        ensure
          zio.close if zio
        end
      end
    end

    protected

    def get_io(io_or_file, offset = 0) # :nodoc:
      if io_or_file.respond_to?(:seek)
        io = io_or_file.dup
        io.seek(offset, ::IO::SEEK_SET)
        io
      else
        file = ::File.open(io_or_file, 'rb')
        file.seek(offset, ::IO::SEEK_SET)
        file
      end
    end

    def open_entry(rewind: false) # :nodoc:
      previous_record = @summary_record
      @summary_record = nil unless rewind
      @current_entry = ::Zip::Entry.read_local_entry(@archive_io)
      return if @current_entry.nil?

      track_entry(rewind: rewind, previous_record: previous_record)
      if @current_entry.incomplete? && @current_entry.compressed_size == 0 && !@complete_entry
        raise StreamingError, @current_entry
      end

      @decompressor = assemble_io
      flush
      @current_entry
    rescue ::Zip::Error => e
      mark_current_entry_failed(e)
      raise
    end

    def track_entry(rewind:, previous_record:) # :nodoc:
      @summary_record =
        if rewind && previous_record
          @summary.restart_entry(previous_record)
        else
          @summary.start_entry(@current_entry.name)
        end
      @entry_finished = false
    end

    def record_consumption(bytes) # :nodoc:
      @summary.record_bytes(@summary_record, bytes)
      return if @summary_record.nil? || @entry_finished || !eof?

      @entry_finished = true
      @summary.mark_complete(@summary_record)
    end

    def finish_entry # :nodoc:
      return if @entry_finished

      @summary.mark_stopped(@summary_record)
    end

    def mark_current_entry_failed(error) # :nodoc:
      return if @summary_record.nil?

      @summary.mark_failed(@summary_record, error.class.name)
      @entry_finished = true
    end

    def assemble_io # :nodoc:
      io = if @current_entry.encrypted?
             raise Error, 'A password is required to decode this zip file.' if @decrypter.nil?

             get_decrypted_io
           else
             @archive_io
           end

      get_decompressor(io)
    end

    def get_decrypted_io # :nodoc:
      header = @archive_io.read(@decrypter.header_bytesize)
      @decrypter.reset!(header)

      compressed_size =
        if @current_entry.incomplete? && @current_entry.crc == 0 &&
           @current_entry.compressed_size == 0 && @complete_entry
          @complete_entry.compressed_size
        else
          @current_entry.compressed_size
        end

      if @decrypter.kind_of?(::Zip::AESDecrypter)
        compressed_size -= @decrypter.header_bytesize
        compressed_size -= ::Zip::AESEncryption::AUTHENTICATION_CODE_LENGTH
      end

      ::Zip::DecryptedIo.new(@archive_io, @decrypter, compressed_size)
    end

    def get_decompressor(io) # :nodoc:
      return ::Zip::NullDecompressor if @current_entry.nil?

      decompressed_size =
        if @current_entry.incomplete? && @current_entry.crc == 0 &&
           @current_entry.size == 0 && @complete_entry
          @complete_entry.size
        else
          @current_entry.size
        end

      decompressor_class = ::Zip::Decompressor.find_by_compression_method(
        @current_entry.compression_method
      )
      if decompressor_class.nil?
        raise ::Zip::CompressionMethodError, @current_entry.compression_method
      end

      decompressor_class.new(io, decompressed_size)
    end

    def produce_input(maxlen = CHUNK_SIZE) # :nodoc:
      @decompressor.read(maxlen)
    rescue ::Zip::Error => e
      mark_current_entry_failed(e)
      raise
    end

    def input_finished? # :nodoc:
      @decompressor.eof?
    end
  end
end

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
