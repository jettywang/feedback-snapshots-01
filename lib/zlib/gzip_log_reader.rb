# frozen_string_literal: true

require "zlib"

# Streams a log made of concatenated gzip members (RFC 1952) from an IO.
#
# Unlike Zlib::GzipReader, which accumulates each whole member in an internal
# buffer, this reader drives a raw deflate stream with fixed-size buffers and
# drains the output incrementally. Its memory use stays bounded by the chosen
# chunk size regardless of member or archive size.
#
# A gzip member is only treated as confirmed once its 8-byte footer (CRC32 and
# ISIZE) has been read and validated. A partial trailing member is therefore
# never counted in #members or #summary and is reported as a truncated tail,
# while every earlier confirmed member (including legal empty members) is
# retained.
class Zlib::GzipLogReader
  GZIP_MAGIC = [0x1f, 0x8b].freeze
  private_constant :GZIP_MAGIC

  FTEXT    = 0x01
  FHCRC    = 0x02
  FEXTRA   = 0x04
  FNAME    = 0x08
  FCOMMENT = 0x10
  private_constant :FTEXT, :FHCRC, :FEXTRA, :FNAME, :FCOMMENT

  # Information about one fully confirmed gzip member.
  Member = Struct.new(:index, :bytes_in, :bytes_out, :crc, :empty) do
    def empty?
      empty
    end
  end

  # Reads concatenated gzip members from +io+. The IO must support #read, #pos
  # and #pos= (a File in binary mode, a StringIO, ...).
  #
  # +chunk_size+ bounds the bytes read from the IO and held in memory at once.
  # Changing it affects buffering only, never which members are confirmed or
  # what data is produced.
  #
  # +gc_pacing+ is the number of streamed chunks between forced garbage
  # collections. Streaming creates a steady stream of dead buffer strings;
  # without pacing, Ruby's lazy GC lets the allocator high-water mark grow with
  # the archive size even though nothing is retained. Periodic collection keeps
  # the resident set flat. Set to nil to disable.
  def initialize(io, chunk_size: 64 * 1024, gc_pacing: 8)
    raise ArgumentError, "chunk_size must be positive" unless chunk_size.positive?
    unless gc_pacing.nil? || gc_pacing.positive?
      raise ArgumentError, "gc_pacing must be positive or nil"
    end

    @io = io
    @chunk_size = chunk_size
    # Keep the bytes processed between collections bounded even when a caller
    # picks a large chunk size: shrink the interval as chunks grow so that at
    # most ~half a MiB of streamed data accumulates before a collection.
    @gc_pacing =
      if gc_pacing.nil?
        nil
      else
        [gc_pacing, (512 * 1024 / chunk_size).clamp(1, gc_pacing)].min
      end
    @chunks_since_gc = 0
    @members = []
    @truncated = false
    @truncation_reason = nil
  end

  # Yields [index, data] chunks for every member, in order. A legal empty member
  # yields nothing but is still counted in #members.
  #
  # The authoritative batch information lives in #members and #summary: a member
  # is recorded there only after its gzip footer (CRC32 + ISIZE) has been read
  # and validated. An incomplete trailing member is therefore never counted and
  # is reported through #truncated?, while every member confirmed earlier is
  # retained, so the batch never shifts by a phantom empty member.
  #
  # Because chunks are streamed while the footer is still ahead of the read
  # cursor, with an unusually small #chunk_size some inflated bytes of a
  # truncated trailing member can reach the block before its missing footer is
  # detected. Those bytes never enter #members/#summary (the member stays
  # uncounted); at the default chunk size the trailing member is withheld
  # entirely.
  def each
    return to_enum(:each) unless block_given?

    index = 0
    loop do
      state = next_member_header_state
      break unless state == :ok

      result = read_member(index) { |chunk| yield([index, chunk]) }
      break if result.nil? # truncated trailing member; flag already set

      index += 1
    end

    self
  end

  # Concatenates the uncompressed data of every confirmed member. Prefer #each
  # for large logs.
  def read
    +"".b.tap do |out|
      each { |_index, chunk| out << chunk }
    end
  end

  # Confirmed members, in order, including legal empty members.
  attr_reader :members

  def truncated?
    @truncated
  end

  attr_reader :truncation_reason

  # Number of confirmed members (legal empty members count once each).
  def member_count
    @members.length
  end

  # Total uncompressed bytes across the confirmed members.
  def total_out
    @members.sum(&:bytes_out)
  end

  # Total compressed bytes consumed by the confirmed members.
  def total_in
    @members.sum(&:bytes_in)
  end

  def summary
    {
      members: member_count,
      total_in: total_in,
      total_out: total_out,
      truncated: truncated?,
      truncation_reason: truncation_reason,
    }
  end

  private

  # Reads, inflates and validates one member, streaming its chunks to the
  # supplied block. Returns the number of uncompressed bytes on success and
  # records the member in #members. Returns nil (with the truncated flag set)
  # when the member cannot be confirmed, i.e. it is an incomplete trailing
  # member; in that case the member is not recorded.
  #
  # Only the most recent chunk is held back: earlier chunks are released once
  # the next read succeeds, and the final chunk once the footer validates, so at
  # most one #chunk_size of an unconfirmed member's data is ever outstanding and
  # memory stays bounded.
  def read_member(index)
    member_start = position
    flags = read_header
    return nil if flags.nil?

    inflate = Zlib::Inflate.new(-Zlib::MAX_WBITS)
    bytes_out = 0
    crc = 0
    fed = 0
    pending = nil
    begin
      until inflate.finished?
        chunk = @io.read(@chunk_size)
        if chunk.nil? || chunk.empty?
          mark_truncated_message("unexpected end of file")
          return nil
        end

        fed += chunk.bytesize
        produced =
          begin
            # inflate stops at the end of the raw deflate stream and ignores
            # any footer or next-member bytes carried in the same chunk, so the
            # output stays correct even when a read overshoots the boundary.
            inflate.inflate(chunk)
          rescue Zlib::DataError, Zlib::BufError
            mark_truncated_message("unexpected end of file")
            return nil
          end

        next if produced.empty?

        # Detach from the zstream's reusable buffer so the chunk is an
        # independent string the next inflate cannot overwrite.
        produced = produced.dup
        pace_gc

        # The previous chunk is now confirmed by another healthy read.
        yield(pending) if pending
        crc = Zlib.crc32(produced, crc)
        bytes_out += produced.bytesize
        pending = produced
      end

      # Rewind any bytes over-fed past the deflate stream so the footer and the
      # following member are read from the right position.
      overshot = fed - inflate.total_in
      @io.pos = position - overshot if overshot.positive?

      unless check_footer(crc, bytes_out)
        # Footer missing or invalid: withhold the final held chunk and do not
        # record the member.
        return nil
      end

      yield(pending) if pending
      @members << Member.new(
        index,
        position - member_start,
        bytes_out,
        crc,
        bytes_out.zero?,
      )
      bytes_out
    ensure
      inflate.close
    end
  end

  # Parses one gzip header (10 fixed bytes plus optional fields) and returns its
  # flags. Returns nil after marking the input truncated when the header cannot
  # be fully read or is invalid.
  def read_header
    header = @io.read(10)
    if header.nil? || header.empty?
      mark_truncated_message("unexpected end of file")
      return nil
    end
    if header.bytesize < 10
      mark_truncated_message("unexpected end of file (truncated gzip header)")
      return nil
    end
    if header[0, 2].bytes != GZIP_MAGIC
      mark_truncated_message("not in gzip format")
      return nil
    end
    if header.getbyte(2) != 8
      mark_truncated_message("unsupported compression method #{header.getbyte(2)}")
      return nil
    end

    flags = header.getbyte(3)
    if (flags & 0xe0) != 0
      mark_truncated_message("unknown flags 0x%02x" % flags)
      return nil
    end

    if (flags & FEXTRA) != 0
      len_bytes = @io.read(2)
      unless len_bytes&.bytesize == 2
        mark_truncated_message("unexpected end of file")
        return nil
      end
      extra_len = len_bytes.unpack1("v")
      unless read_exact(extra_len)
        mark_truncated_message("unexpected end of file")
        return nil
      end
    end

    if (flags & FNAME) != 0
      return nil unless skip_zero_terminated
    end
    if (flags & FCOMMENT) != 0
      return nil unless skip_zero_terminated
    end
    if (flags & FHCRC) != 0
      unless read_exact(2)
        mark_truncated_message("unexpected end of file")
        return nil
      end
    end

    flags
  end

  def check_footer(crc, bytes_out)
    footer = @io.read(8)
    unless footer&.bytesize == 8
      mark_truncated_message("footer is not found")
      return false
    end

    stored_crc, stored_size = footer.unpack("V2")
    if stored_crc != crc
      # A full member with a mismatched CRC is genuine corruption, not a
      # truncated tail: surface it instead of silently dropping the member.
      raise Zlib::GzipFile::CRCError, "invalid compressed data -- crc error"
    end
    if stored_size != (bytes_out & 0xffffffff)
      raise Zlib::GzipFile::LengthError, "invalid compressed data -- length error"
    end

    true
  end

  def skip_zero_terminated
    loop do
      byte = @io.read(1)
      if byte.nil? || byte.empty?
        mark_truncated_message("unexpected end of file")
        return false
      end
      return true if byte == "\x00"
    end
  end

  def read_exact(length)
    return true if length.zero?

    data = @io.read(length)
    !data.nil? && data.bytesize == length
  end

  # Peeks at the next two bytes and classifies what follows the last confirmed
  # member:
  #   :ok        - a complete gzip magic number begins a new member
  #   :end       - no bytes remain; this is a clean end of input
  #   :truncated - a partial or invalid header begins a member that cannot be
  #                confirmed, so the input has a truncated tail
  def next_member_header_state
    magic = @io.read(2)
    if magic.nil? || magic.empty?
      :end
    elsif magic.bytesize < 2 || magic.bytes != GZIP_MAGIC
      mark_truncated_message(
        if magic && magic.bytesize < 2
          "unexpected end of file (truncated gzip header)"
        else
          "not in gzip format"
        end,
      )
      :truncated
    else
      @io.pos = position - 2
      :ok
    end
  end

  def position
    @io.pos
  end

  # Reclaims the short-lived buffers produced by each read/inflate cycle before
  # they can inflate the allocator's high-water mark. The reader's live state is
  # only the current pending chunk and a few fixed objects, so a collection here
  # keeps resident memory bounded without touching the confirmed members.
  def pace_gc
    return if @gc_pacing.nil?

    @chunks_since_gc += 1
    GC.start if (@chunks_since_gc % @gc_pacing).zero?
  end

  def mark_truncated_message(message)
    @truncated = true
    @truncation_reason = message
  end
end
