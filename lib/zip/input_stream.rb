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

    # Wraps the archive IO so that a decompressor can only ever see the bytes
    # belonging to the current entry. Without this, Zlib can read past the
    # declared compressed size looking for the end of a damaged stream, taking
    # bytes that belong to the next entry with it.
    class BoundedIo # :nodoc:all
      attr_reader :entry

      def initialize(io, length, entry)
        @io = io
        @remaining = length
        @entry = entry
      end

      def read(maxlen = nil)
        # The decompressor only asks for more data once it has run out. If
        # the entry's own bytes have all been consumed but the decompressor
        # still wants more, the entry is truncated: do not let it borrow data
        # from the next entry.
        truncated! if @remaining.zero?

        wanted = maxlen.nil? ? @remaining : [maxlen, @remaining].min
        data = @io.read(wanted)
        truncated! if data.nil? || data.empty?

        @remaining -= data.bytesize
        data
      end

      def eof?
        @remaining.zero?
      end

      private

      def truncated!
        raise ::Zip::EntryVerificationError.new(
          @entry, 'compressed data ends before the entry does'
        )
      end
    end

    include ::Zip::IOExtras::AbstractInputStream

    # Opens the indicated zip file. An exception is thrown
    # if the specified offset in the specified filename is
    # not a local zip entry header.
    #
    # @param context [String||IO||StringIO] file path or IO/StringIO object
    # @param offset [Integer] offset in the IO/StringIO
    # This method also accepts the standard IO encoding options:
    # `external_encoding:`, `internal_encoding:` and `encoding:`.
    def initialize(context, offset: 0, decrypter: nil, **opts)
      super(**opts)
      @archive_io = get_io(context, offset)
      @decompressor = ::Zip::NullDecompressor
      @decrypter = decrypter
      @current_entry = nil
      @complete_entry = nil
      reset_entry_verification
    end

    # Close this InputStream. All further IO will raise an IOError.
    def close
      @archive_io.close
    end

    # Returns an Entry object and positions the stream at the beginning of
    # the entry data. It is necessary to call this method on a newly created
    # InputStream before reading from the first entry in the archive.
    # Returns nil when there are no more entries.
    def get_next_entry
      unless @current_entry.nil?
        raise StreamingError, @current_entry if @current_entry.incomplete?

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
      open_entry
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
      return (maxlen.nil? || maxlen.zero? ? '' : nil) if eof?

      output = produce_input(maxlen)

      if out_string.nil?
        output.force_encoding(@internal_encoding || @external_encoding)
      else
        encoding = out_string.encoding
        out_string.replace(output).force_encoding(encoding)
      end
    end

    # Returns the size of the current entry, or `nil` if there isn't one.
    def size
      return if @current_entry.nil?

      @current_entry.size
    end

    # True once the current entry has been read all the way to its end and its
    # CRC-32 has been checked against the value recorded in the archive (or,
    # for AES-encrypted entries, its authentication code has been checked).
    #
    # Reading only a preview of an entry does not set this: being able to read
    # some of an entry is a different state from having verified all of it.
    # Call `read` until it returns `nil` (or `eof?` is true) to complete an
    # entry. A damaged entry raises `Zip::EntryVerificationError` when that
    # happens, so it is never reported as verified.
    def entry_verified?
      @entry_verified
    end
    alias entry_complete? entry_verified?

    class << self
      # Same as #initialize but if a block is passed the opened
      # stream is passed to the block and closed when the block
      # returns.
      def open(filename_or_io, offset: 0, decrypter: nil, **opts)
        zio = new(filename_or_io, offset: offset, decrypter: decrypter, **opts)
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

    def open_entry # :nodoc:
      @current_entry = ::Zip::Entry.read_local_entry(@archive_io)
      reset_entry_verification
      return if @current_entry.nil?

      if @current_entry.incomplete? && @current_entry.compressed_size == 0 && !@complete_entry
        raise StreamingError, @current_entry
      end

      @decompressor = assemble_io
      flush
      @current_entry
    end

    # Resets the state that decides when the current entry has been read to
    # its true end and verified. This is separate from whether the entry can
    # be read at all: a member can be readable (and a preview of it returned)
    # while it has not yet been verified as complete.
    def reset_entry_verification # :nodoc:
      @entry_crc = 0
      @entry_verified = false
    end

    def assemble_io # :nodoc:
      io = if @current_entry.encrypted?
             raise Error, 'A password is required to decode this zip file.' if @decrypter.nil?

             @decrypted_io = get_decrypted_io
           else
             @decrypted_io = nil
             raw_entry_io
           end

      get_decompressor(io)
    end

    # The archive IO restricted to the current entry's compressed data. This
    # keeps the decompressor from reading into the next entry when the entry
    # is damaged and its compressed stream has no proper end.
    def raw_entry_io # :nodoc:
      length = if @current_entry.incomplete? && @current_entry.crc == 0 &&
                  @current_entry.compressed_size == 0 && @complete_entry
                 @complete_entry.compressed_size
               else
                 @current_entry.compressed_size
               end

      ::Zip::InputStream::BoundedIo.new(@archive_io, length, @current_entry)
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
        check_aes_sizes(compressed_size)
      end

      ::Zip::DecryptedIo.new(@archive_io, @decrypter, compressed_size)
    end

    def get_decompressor(io) # :nodoc:
      return ::Zip::NullDecompressor if @current_entry.nil?

      decompressor_class = ::Zip::Decompressor.find_by_compression_method(
        @current_entry.compression_method
      )
      if decompressor_class.nil?
        raise ::Zip::CompressionMethodError, @current_entry.compression_method
      end

      decompressor_class.new(io, decompressed_size)
    end

    def decompressed_size # :nodoc:
      if @current_entry.incomplete? && @current_entry.crc == 0 &&
         @current_entry.size == 0 && @complete_entry
        @complete_entry.size
      else
        @current_entry.size
      end
    end

    def produce_input(maxlen = CHUNK_SIZE) # :nodoc:
      output = @decompressor.read(maxlen)
      track_entry_output(output)
      verify_entry_integrity
      output
    end

    def input_finished? # :nodoc:
      verify_entry_integrity
      @decompressor.eof?
    end

    private

    # The sizes in the entry headers are not covered by the AES
    # authentication code, so make sure that they are consistent with each
    # other before trusting them.
    def check_aes_sizes(payload_size)
      raise Error, 'Invalid AES encrypted entry size' if payload_size.negative?
      return unless @current_entry.compression_method == ::Zip::COMPRESSION_METHOD_STORE

      # Stored data is the same size as its encrypted form.
      raise Error, 'Invalid AES encrypted entry size' if payload_size != decompressed_size
    end

    # The CRC-32 to check the current entry against, preferring the central
    # directory's value for entries whose local header has a data descriptor
    # (bit 3 set), as the local header then carries no usable one.
    def expected_entry_crc # :nodoc:
      return @complete_entry.crc if using_complete_entry_values?

      @current_entry.crc
    end

    def using_complete_entry_values? # :nodoc:
      @current_entry &&
        @current_entry.incomplete? && @current_entry.crc == 0 &&
        @current_entry.size == 0 && @current_entry.compressed_size == 0 &&
        !@complete_entry.nil?
    end

    # Accounts for the decompressed data handed back to the caller, so that
    # the entry can be checked against its recorded CRC-32 when its end is
    # reached. This is deliberately not done for a preview: only an entry that
    # has been read all the way to its end can be verified.
    def track_entry_output(output) # :nodoc:
      return if output.nil? || output.empty?
      return if @current_entry.nil? || @current_entry.directory?

      @entry_crc = ::Zlib.crc32(output, @entry_crc)
    end

    # Called whenever the decompressor is asked for more data. Once the
    # decompressor has reached the end of the entry, and not before, the
    # entry's whole content has been seen and can be checked.
    def verify_entry_integrity
      @decrypted_io.finish! if @decrypted_io && @decompressor.eof?
      finalize_entry_verification if !@entry_verified && @decompressor.eof?
    end

    def finalize_entry_verification # :nodoc:
      return if @current_entry.nil?

      # A directory has no data to check, so reaching its end is all there is.
      unless @current_entry.directory?
        # AES entries do not store a CRC-32; their authentication code,
        # checked by `DecryptedIo#finish!`, is what proves the data is
        # intact. The declared size is deliberately not compared here: a
        # wrong declared size is handled separately by `Entry#create_file`,
        # and the CRC-32 already covers the content.
        unless @current_entry.aes? || @entry_crc == expected_entry_crc
          raise_verification_error('CRC-32 mismatch')
        end
      end

      @entry_verified = true
    end

    def raise_verification_error(reason) # :nodoc:
      raise ::Zip::EntryVerificationError.new(@current_entry, reason)
    end
  end
end

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
