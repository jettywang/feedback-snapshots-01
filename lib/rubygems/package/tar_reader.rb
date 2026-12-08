# frozen_string_literal: true

# rubocop:disable Style/AsciiComments

# Copyright (C) 2004 Mauricio Julio Fernández Pradier
# See LICENSE.txt for additional licensing information.

# rubocop:enable Style/AsciiComments

##
# TarReader reads tar files and allows iteration over their items

class Gem::Package::TarReader
  include Enumerable

  ##
  # Creates a new TarReader on +io+ and yields it to the block, if given.
  #
  # When +strict+ is true a header block shorter than 512 bytes at the end
  # of the stream raises Gem::Package::TruncatedMemberError instead of being
  # parsed permissively.  Package inspection uses strict mode so an
  # incomplete outer TAR member is reported at the correct boundary.

  def self.new(io, strict: false)
    reader = super(io, strict: strict)

    return reader unless block_given?

    begin
      yield reader
    ensure
      reader.close
    end

    nil
  end

  attr_reader :io # :nodoc:

  ##
  # Creates a new tar file reader on +io+ which needs to respond to #pos,
  # #eof?, #read, #getc and #pos=

  def initialize(io, strict: false)
    @io = io
    @init_pos = io.pos
    @strict = strict
  end

  ##
  # Close the tar file

  def close
  end

  ##
  # Iterates over files in the tarball yielding each entry

  def each
    return enum_for __method__ unless block_given?

    until @io.eof? do
      begin
        header = read_header
      rescue ArgumentError => e
        # Specialize only exceptions from Gem::Package::TarHeader.strict_oct
        raise e unless e.message.match?(/ is not an octal string$/)
        raise Gem::Package::TarInvalidError, e.message
      end

      return if header.empty?
      entry = Gem::Package::TarReader::Entry.new header, @io
      yield entry
      entry.close
    end
  end

  ##
  # Reads the next 512-byte header block.  In strict mode a short final
  # block is an outer-TAR truncation rather than a permissively parsed header.

  def read_header # :nodoc:
    return Gem::Package::TarHeader.from @io unless @strict

    raw = @io.read 512
    return Gem::Package::TarHeader.from_block(nil) if raw.nil?

    if raw.bytesize < 512
      header_offset = @io.respond_to?(:pos) ? @io.pos - raw.bytesize : nil
      raise Gem::Package::TruncatedMemberError.new(
        "outer TAR header is truncated: expected 512 bytes but only " \
          "#{raw.bytesize} were read",
        nil,
        member: nil,
        offset: header_offset,
        declared_size: 512,
        available_size: raw.bytesize
      )
    end

    Gem::Package::TarHeader.from_block raw
  end

  alias_method :each_entry, :each

  ##
  # NOTE: Do not call #rewind during #each

  def rewind
    if @init_pos == 0
      @io.rewind
    else
      @io.pos = @init_pos
    end
  end

  ##
  # Seeks through the tar file until it finds the +entry+ with +name+ and
  # yields it.  Rewinds the tar file to the beginning when the block
  # terminates.

  def seek(name) # :yields: entry
    found = find do |entry|
      entry.full_name == name
    end

    return unless found

    yield found
  ensure
    rewind
  end
end

require_relative "tar_reader/entry"
