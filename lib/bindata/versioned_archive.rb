require 'zlib'
require 'bindata/record'
require 'bindata/int'
require 'bindata/string'

module BinData
  # A VersionedArchive stores fixed length, append only version records for
  # device archives.  Every record occupies exactly +slot_size+ bytes so each
  # record has an exact, independently verifiable boundary.
  #
  # Two on disk formats are supported:
  #
  # * <tt>:v1</tt> - the original format, retained for round trip
  #   compatibility with existing archives.
  # * <tt>:v2</tt> - the current format, which adds a CRC32 checksum and a
  #   commit marker so a torn (partially written) slot and byte level
  #   corruption are detected when the archive is reopened.
  #
  # Updates are appended rather than overwriting earlier slots.  A failed
  # update leaves an aborted slot behind, but it can never overwrite or mix
  # with a neighbouring committed record.  Failed updates are reported with
  # an independent Receipt instead of a success status.
  #
  # Archives are streamed one slot at a time; large files never need to be
  # resident in memory in their entirety.
  class VersionedArchive
    HEADER_SIZE     = 32
    MAGIC           = "BDAR".b
    FORMAT_V1       = 1
    FORMAT_V2       = 2
    DEFAULT_KEY_LEN = 16
    HEADER_RESERVED = 19

    # State byte stored at the end of every v2 slot.
    STATE_TORN      = 0x00
    STATE_COMMITTED = 0x01
    STATE_ABORTED   = 0x02

    # A read only view of a single committed or aborted slot.
    class Record
      attr_reader :key, :version_no, :payload, :slot_index, :offset,
                  :state, :crc_ok

      def initialize(key, version_no, payload, slot_index, offset, state, crc_ok)
        @key = key
        @version_no = version_no
        @payload = payload
        @slot_index = slot_index
        @offset = offset
        @state = state
        @crc_ok = crc_ok
      end

      def committed?
        @state == VersionedArchive::STATE_COMMITTED
      end

      def aborted?
        @state == VersionedArchive::STATE_ABORTED
      end

      def ==(other)
        other.is_a?(Record) &&
          key == other.key &&
          version_no == other.version_no &&
          payload == other.payload
      end
      alias eql? ==

      def hash
        [key, version_no, payload].hash
      end

      def to_h
        { key: key, version: version_no, payload: payload,
          slot_index: slot_index, offset: offset, state: state }
      end
    end

    # The outcome of a single #update attempt.  A short write or other IO
    # failure produces +ok? == false+ with failure details rather than an
    # ambiguous success.
    class Receipt
      attr_reader :ok, :key, :version_no, :offset, :slot_index, :state,
                  :error, :bytes_written, :bytes_expected

      def initialize(ok:, key:, version_no:, offset: nil, slot_index: nil,
                     state: nil, error: nil, bytes_written: nil,
                     bytes_expected: nil)
        @ok = ok
        @key = key
        @version_no = version_no
        @offset = offset
        @slot_index = slot_index
        @state = state
        @error = error
        @bytes_written = bytes_written
        @bytes_expected = bytes_expected
      end

      def ok?
        @ok
      end

      def short_write?
        @error.is_a?(BinData::IO::ShortWrite)
      end

      def to_h
        { ok: ok, key: key, version: version_no, offset: offset,
          slot_index: slot_index, state: state, error: error&.class,
          bytes_written: bytes_written, bytes_expected: bytes_expected }
      end
    end

    # Raised when a slot that claims to be committed fails its checksum, or
    # when an archive does not have a valid header.
    class CorruptArchiveError < IOError; end

    # Raised by #update! when an update cannot be fully written.
    class UpdateFailedError < IOError
      attr_reader :receipt

      def initialize(receipt)
        @receipt = receipt
        super(receipt.error ? receipt.error.message : "update failed")
      end
    end

    class Header < BinData::Record
      endian :big
      string :magic, read_length: 4, asserted_value: MAGIC
      uint16 :format_version
      uint16 :header_crc
      uint32 :slot_size
      uint8  :key_length
      string :reserved, read_length: HEADER_RESERVED
    end

    class V1Slot < BinData::Record
      endian :big
      string :key_bytes, read_length: :slot_key_length
      uint32 :version_no
      string :payload, read_length: :payload_length

      def slot_key_length
        eval_parameter(:key_length)
      end

      def payload_length
        get_parameter(:slot_size) - slot_key_length - 4
      end
    end

    class V2Slot < BinData::Record
      endian :big
      string :key_bytes, read_length: :slot_key_length
      uint32 :version_no
      uint32 :crc32
      string :payload, read_length: :payload_length
      uint8  :state

      def slot_key_length
        eval_parameter(:key_length)
      end

      def payload_length
        get_parameter(:slot_size) - slot_key_length - 4 - 4 - 1
      end
    end

    # Opens an existing archive, or creates a new one when +create+ is true.
    #
    # Parameters:
    # +io+::         A path (String) or a seekable, readable IO object.
    # +create+::     Create the file if it does not exist.
    # +format+::     Format for new archives (+:v1+ or +:v2+, default +:v2+).
    # +slot_size+::  Fixed slot size for new archives (default 40).
    # +key_length+:: Fixed key width for new archives (default 16).
    def self.open(io, create: false, format: :v2, slot_size: 40,
                  key_length: DEFAULT_KEY_LEN)
      owns_file = io.respond_to?(:to_str)
      file = owns_file ? File.open(io.to_str, File::RDWR | File::CREAT | File::BINARY) : io

      begin
        if VersionedArchive.stream_size(file).zero?
          raise Errno::ENOENT, "no archive present" unless create

          archive = new(file, format: format, slot_size: slot_size,
                        key_length: key_length)
          archive.write_header
        else
          archive = new(file)
          archive.read_header
        end
        archive.own_file! if owns_file
      rescue StandardError
        file.close if owns_file
        raise
      end

      if block_given?
        begin
          yield archive
        ensure
          archive.close
        end
      else
        archive
      end
    end

    def initialize(file, format: :v2, slot_size: 40,
                   key_length: DEFAULT_KEY_LEN)
      @file = file
      @owns_file = false
      @format = format == :v1 ? FORMAT_V1 : FORMAT_V2
      @slot_size = slot_size
      @key_length = key_length
      @closed = false
      @aborted = []
      @corruption = []
      @append_offset = nil
      validate_geometry if @slot_size
    end
    # Creates and persists the header for a brand new archive.
    def write_header
      validate_geometry
      @file.seek(0, File::SEEK_SET)
      header = Header.new
      header.magic = MAGIC
      header.format_version = @format
      header.slot_size = @slot_size
      header.key_length = @key_length
      header.reserved = "\x00".b * HEADER_RESERVED
      header.header_crc = 0

      binary = header.to_binary_s
      crc = Zlib.crc32(binary) & 0xffff
      binary.setbyte(6, (crc >> 8) & 0xff)
      binary.setbyte(7, crc & 0xff)

      writer.writebytes(binary)
      flush_writer
      @append_offset = HEADER_SIZE
      self
    end

    # Reads and validates the header of an existing archive.
    def read_header
      @file.seek(0, File::SEEK_SET)
      raw = @file.read(HEADER_SIZE)
      raise CorruptArchiveError, "header is truncated" if raw.nil? || raw.bytesize < HEADER_SIZE

      begin
        header = Header.read(raw)
      rescue BinData::ValidityError => e
        raise CorruptArchiveError, "invalid archive header: #{e.message}"
      end

      @format = header.format_version
      unless [FORMAT_V1, FORMAT_V2].include?(@format)
        raise CorruptArchiveError, "unknown format version #{@format}"
      end

      @slot_size = header.slot_size
      @key_length = header.key_length
      validate_geometry

      zeroed = raw.dup
      zeroed.setbyte(6, 0)
      zeroed.setbyte(7, 0)
      expected_crc = Zlib.crc32(zeroed) & 0xffff
      if header.header_crc != expected_crc
        raise CorruptArchiveError, "header checksum mismatch"
      end

      @append_offset = VersionedArchive.stream_size(@file)
      self
    end

    # Appends a new version record.  The method never raises for write
    # failures; it always returns a Receipt.  Use #update! if a failure must
    # raise.
    def update(key, version_no, payload)
      ensure_open!
      key_bytes = normalize_key(key)
      payload_bytes = normalize_payload(payload)
      slot_index = slot_count
      # Always append on a slot boundary.  If a previous torn write left a
      # partial slot at the end of the file, this overwrites only that
      # uncommitted slot and leaves every committed neighbour untouched.
      offset = slot_offset(slot_index)
      @append_offset = offset

      begin
        @file.seek(offset, File::SEEK_SET)
        writer.writebytes(build_slot(key_bytes, version_no, payload_bytes))
        @file.flush
      rescue BinData::IO::ShortWrite, IOError, SystemCallError => e
        # Reserve the whole slot.  The partial bytes are left behind as an
        # aborted slot; the next append starts at the next slot boundary so
        # it can never overwrite or mix with a neighbouring record.
        @append_offset = offset + @slot_size
        receipt = failure_receipt(key_bytes, version_no, slot_index, offset,
                                  e, @slot_size)
        note_aborted(receipt)
        return receipt
      end

      @append_offset = offset + @slot_size
      Receipt.new(ok: true, key: key_bytes, version_no: version_no,
                  offset: offset, slot_index: slot_index,
                  state: STATE_COMMITTED)
    end

    # Like #update but raises UpdateFailedError when the write fails.
    def update!(key, version_no, payload)
      receipt = update(key, version_no, payload)
      raise UpdateFailedError, receipt unless receipt.ok?

      receipt
    end

    # Returns the latest committed Record for +key+, or nil if none exists.
    def read(key)
      key_bytes = normalize_key(key)
      latest = nil
      each_record do |record|
        latest = record if record.committed? && record.key == key_bytes
      end
      latest
    end

    # All committed version numbers for +key+, in on disk order.  Torn and
    # aborted slots are never counted.
    def versions(key)
      key_bytes = normalize_key(key)
      result = []
      each_record do |record|
        result << record.version_no if record.committed? && record.key == key_bytes
      end
      result
    end

    # Streams every committed, checksum valid record, one slot at a time.
    # Pass <tt>include_aborted: true</tt> to also yield aborted slots, and
    # <tt>include_corrupt: true</tt> to yield committed slots whose checksum
    # failed.
    def each_record(include_aborted: false, include_corrupt: false, &block)
      return to_enum(:each_record, include_aborted: include_aborted,
                                  include_corrupt: include_corrupt) unless block

      ensure_open!
      scan_slots do |record|
        next if record.aborted? && !include_aborted
        next if record.committed? && record.crc_ok == false && !include_corrupt

        yield record
      end
    end

    # Slots that were left behind by failed updates, in on disk order.
    def aborted_records
      @aborted || []
    end

    # Committed slots whose checksum failed when last scanned (v2 only).
    def corrupt_records
      @corruption || []
    end

    # Number of complete slots currently occupying the archive, including
    # aborted ones.  A partial tail slot is not counted.
    def slot_count
      ensure_open!
      ((append_offset - HEADER_SIZE) / @slot_size).to_i
    end

    # Byte offset at which the next slot will be appended.  Cached after open
    # so steady state updates do not pay for end-of-file seeks.
    def append_offset
      @append_offset ||= VersionedArchive.stream_size(@file)
    end

    def format
      @format == FORMAT_V1 ? :v1 : :v2
    end

    attr_reader :slot_size, :key_length

    def close
      return if @closed

      begin
        flush_writer
      ensure
        @file.close if @owns_file
        @closed = true
      end
    end

    def closed?
      @closed
    end

    # Marks a file opened by VersionedArchive.open(path) for closing.
    def own_file! # :nodoc:
      @owns_file = true
      self
    end

    private

    def validate_geometry
      if @slot_size.nil? || @slot_size <= 0
        raise ArgumentError, "slot_size must be positive"
      end
      if @key_length.nil? || @key_length <= 0
        raise ArgumentError, "key_length must be positive"
      end

      overhead = @key_length + 4 + (@format == FORMAT_V2 ? 5 : 0)
      if @slot_size < overhead
        raise ArgumentError,
              "slot_size #{@slot_size} is too small; minimum is #{overhead}"
      end
    end

    def writer
      @writer ||= BinData::IO::Write.new(@file)
    end

    def flush_writer
      writer.flush
      @file.flush
    end

    def build_slot(key_bytes, version_no, payload_bytes)
      if @format == FORMAT_V1
        key_bytes + [version_no].pack("N") + payload_bytes
      else
        prefix = key_bytes + [version_no].pack("N")
        crc = Zlib.crc32(prefix + payload_bytes)
        prefix + [crc].pack("N") + payload_bytes + [STATE_COMMITTED].pack("C")
      end
    end

    def normalize_key(key)
      bytes = key.to_s.dup.force_encoding(Encoding::BINARY)
      if bytes.bytesize > @key_length
        raise ArgumentError,
              "key is #{bytes.bytesize} bytes but key_length is #{@key_length}"
      end

      bytes << "\x00".b while bytes.bytesize < @key_length
      bytes
    end

    def normalize_payload(payload)
      bytes = payload.to_s.dup.force_encoding(Encoding::BINARY)
      capacity = payload_capacity
      if bytes.bytesize > capacity
        raise ArgumentError,
              "payload is #{bytes.bytesize} bytes but slot capacity is #{capacity}"
      end

      bytes << "\x00".b while bytes.bytesize < capacity
      bytes
    end

    def payload_capacity
      @payload_capacity ||=
        @slot_size - @key_length - 4 - (@format == FORMAT_V2 ? 5 : 0)
    end

    def slot_offset(index)
      HEADER_SIZE + (index * @slot_size)
    end

    def failure_receipt(key_bytes, version_no, slot_index, offset, error,
                        bytes_expected)
      written = error.respond_to?(:bytes_written) ? error.bytes_written : nil
      Receipt.new(ok: false, key: key_bytes, version_no: version_no,
                  offset: offset, slot_index: slot_index,
                  state: STATE_ABORTED, error: error,
                  bytes_written: written, bytes_expected: bytes_expected)
    end

    def note_aborted(receipt)
      @aborted << Record.new(receipt.key, receipt.version_no, "".b,
                             receipt.slot_index, receipt.offset,
                             STATE_ABORTED, false)
    end

    def ensure_open!
      raise IOError, "archive is closed" if @closed
    end

    # Works for both real files (which expose #size/#stat) and arbitrary
    # seekable IO objects by seeking to the end.
    def self.stream_size(file)
      size = file.size if file.respond_to?(:size)
      return size unless size.nil?

      current = file.pos
      file.seek(0, File::SEEK_END)
      file.pos
    ensure
      file.seek(current, File::SEEK_SET) if current
    end

    def scan_slots
      @aborted = []
      @corruption = []
      total_bytes = append_offset - HEADER_SIZE
      complete_slots = (total_bytes / @slot_size).to_i

      complete_slots.times do |index|
        offset = slot_offset(index)
        @file.seek(offset, File::SEEK_SET)
        raw = @file.read(@slot_size)

        if raw.nil? || raw.bytesize < @slot_size
          # A short read inside the expected span: treat the slot as torn.
          @aborted << Record.new("".b, nil, "".b, index, offset,
                                 STATE_ABORTED, false)
          next
        end

        record = parse_slot(raw, index, offset)
        if record.aborted?
          @aborted << record
        elsif record.committed? && record.crc_ok == false
          @corruption << record
        end
        yield record
      end

      # Any bytes beyond the last complete slot are a torn tail left by a
      # writer that died mid record.  It has no exact boundary, so it is
      # reported as aborted rather than parsed.
      remainder = total_bytes - (complete_slots * @slot_size)
      if remainder.positive?
        offset = slot_offset(complete_slots)
        torn = Record.new("".b, nil, "".b, complete_slots, offset,
                          STATE_ABORTED, false)
        @aborted << torn
        yield torn
      end
    end
    def parse_slot(raw, index, offset)
      key = raw.byteslice(0, @key_length)
      version = raw.byteslice(@key_length, 4).unpack1("N")

      if @format == FORMAT_V1
        payload = raw.byteslice(@key_length + 4, payload_capacity)
        return Record.new(key, version, payload, index, offset,
                          STATE_COMMITTED, true)
      end

      crc = raw.byteslice(@key_length + 4, 4).unpack1("N")
      payload_start = @key_length + 8
      payload = raw.byteslice(payload_start, payload_capacity)
      marker = raw.getbyte(raw.bytesize - 1)

      expected = Zlib.crc32(key + raw.byteslice(@key_length, 4) + payload)
      crc_ok = (crc == expected)

      if marker == STATE_ABORTED
        state = STATE_ABORTED
      elsif marker == STATE_COMMITTED
        # A committed marker with a bad checksum is corruption, not a torn
        # write: keep it visible as committed but flagged so the caller can
        # quarantine it while neighbours stay readable.
        state = STATE_COMMITTED
      else
        # Uncommitted marker or garbage: treat as torn.
        state = STATE_ABORTED
      end

      Record.new(key, version, payload, index, offset, state, crc_ok)
    end
  end
end
