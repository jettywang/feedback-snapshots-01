# frozen_string_literal: true

require 'stringio'

module SmarterCSV
  #
  # Appends logical CSV records to an existing file produced by SmarterCSV::Writer,
  # while preserving the exact on-disk format the file already has (BOM, separators,
  # quote character, header order).
  #
  # Before any byte is written, Appender performs a boundary pre-check:
  #   1. reads the file the same way a consumer does (SmarterCSV::Reader), proving every
  #      existing record — including records spanning multiple physical lines — parses;
  #   2. runs an independent byte-level scan that locates the exact end of the last
  #      complete logical record and rejects any tail that ends inside a quoted field or
  #      carries dangling bytes after the final row separator;
  #   3. snapshots the file identity (size, inode, mtime).
  #
  # At commit time the snapshot is re-checked: if another process moved, replaced, or
  # extended the file after the pre-check, the write is refused instead of silently
  # landing in the wrong place. The whole payload is then issued as a single append
  # write, so a concurrent reader only ever observes complete logical records.
  #
  # When the target does not exist or is empty, Appender delegates to SmarterCSV::Writer
  # unchanged — new files keep their original writing behavior (header line, optional BOM,
  # header discovery).
  #
  class Appender
    UTF8_BOM_BYTES = "\xEF\xBB\xBF".b.freeze

    # Options accepted from the Writer option vocabulary. Everything else is either
    # derived from the existing file or rejected, so an append can never silently change
    # the file's format.
    PASSTHROUGH_WRITER_OPTIONS = %i[
      col_sep row_sep quote_char force_quotes disable_auto_quoting
      value_converters encoding write_nil_value write_empty_value
    ].freeze

    attr_reader :headers, :col_sep, :row_sep, :quote_char, :options, :preflight, :output_file

    def self.default_options
      Writer::Options::DEFAULT_OPTIONS
    end

    def initialize(file_path, given_options = {})
      @path = coerce_path(file_path)
      @given_options = given_options
      @options = Writer::Options::DEFAULT_OPTIONS.merge(given_options)

      if !File.exist?(@path) || File.size(@path).zero?
        bootstrap_new_file
      else
        preflight_existing_file
      end
    end

    def <<(data)
      case data
      when Hash
        append_hash(data)
      when Array
        data.each { |item| self << item }
      when NilClass
        # ignore, mirroring Writer
      else
        raise InvalidInputData, "Invalid data type: #{data.class}. Must be a Hash or an Array."
      end
      self
    end

    def finalize
      if @new_file_writer
        @new_file_writer.finalize
        return
      end

      payload = @buffer_io.string
      return if payload.empty?

      # Re-validate the boundary snapshot immediately before the write. Any external
      # change after the pre-check aborts the append — nothing is written.
      current = File.stat(@path)
      unless same_file?(current, @preflight[:stat])
        raise FileChangedDuringAppend,
              "the file at #{@path} was replaced or moved after the pre-check; " \
              "refusing to append to a different file"
      end
      unless current.size == @preflight[:stat].size && current.mtime.nsec == @preflight[:stat].mtime.nsec
        raise FileChangedDuringAppend,
              "the file at #{@path} changed (size/mtime) after the pre-check; " \
              "refusing to append past an endpoint we no longer own"
      end

      # Single O_APPEND write of the complete payload: readers can only observe whole
      # logical records, never a half-written row.
      @output_file.write(payload)
      @output_file.flush
      @output_file.fsync rescue nil
      @output_file.close
      @output_file = nil
      @buffer_io = new_buffer
      nil
    end

    private

    def coerce_path(file_path_or_io)
      return file_path_or_io.to_path if file_path_or_io.respond_to?(:to_path)
      return file_path_or_io if file_path_or_io.is_a?(String)

      raise ArgumentError,
            "SmarterCSV::Appender needs a file path (String or #to_path) so it can verify " \
            "the file boundary and reopen it in append mode, but got #{file_path_or_io.class}"
    end

    # --- new / empty file: keep the original Writer behavior exactly -----------------

    def bootstrap_new_file
      @new_file_writer = Writer.new(@path, @given_options)
      @output_file = nil
      # Writer's attr_reader is declared at module scope, so read the state via ivars.
      @headers = @new_file_writer.instance_variable_get(:@headers)
      @col_sep = @new_file_writer.instance_variable_get(:@col_sep)
      @row_sep = @new_file_writer.instance_variable_get(:@row_sep)
      @quote_char = @new_file_writer.instance_variable_get(:@quote_char)
      @preflight = nil
    end

    # --- existing file: verify before touching anything ------------------------------

    def preflight_existing_file
      reject_incompatible_options!

      stat = File.stat(@path)
      reader_output = read_with_consumer(stat)
      # quote_char has no auto-detection in the Reader (it always defaults to '"'), so an
      # explicitly supplied quote_char is the source of truth; col_sep/row_sep are detected.
      reader_output[:quote_char] = @options[:quote_char] if @given_options.key?(:quote_char)
      scan = scan_boundaries(reader_output[:col_sep], reader_output[:row_sep], reader_output[:quote_char], stat.size)

      @headers = resolve_output_headers(reader_output[:headers])
      @col_sep = reader_output[:col_sep]
      @row_sep = reader_output[:row_sep]
      @quote_char = reader_output[:quote_char]

      @preflight = {
        stat: stat,
        append_offset: scan[:last_record_end],
        bom: scan[:bom],
        header_fields: scan[:header_fields],
        data_records: scan[:data_records],
      }

      # Rows are serialized through a header-locked Writer pointed at an in-memory buffer.
      # Nothing reaches disk until finalize passes the change check.
      writer_options = passthrough_options.merge(
        headers: @headers,
        discover_headers: false,
        write_headers: false,
        write_bom: false,
        col_sep: @col_sep,
        row_sep: @row_sep,
        quote_char: @quote_char,
      )
      @row_writer = Writer.new(@buffer_io = new_buffer, writer_options)
      @output_file = File.open(@path, "ab:#{reader_output[:file_encoding]}")
    end

    def reject_incompatible_options!
      if @given_options.key?(:map_headers)
        raise ValidationError,
              "map_headers cannot be used when appending: the existing header line must stay unchanged"
      end
      if @given_options.key?(:write_headers) && @given_options[:write_headers] != false
        raise ValidationError,
              "write_headers must be false (or omitted) when appending to an existing file"
      end
      if @given_options.key?(:write_bom) && @given_options[:write_bom] != false
        raise ValidationError,
              "write_bom must be false (or omitted) when appending to an existing file"
      end
    end

    # Drives a real Reader over the file so the pre-check uses the exact code path the
    # continuously-running consumer uses. Returns the resolved format and parsed headers.
    def read_with_consumer(stat)
      reader_options = passthrough_options.merge(
        missing_headers: :raise,   # extra columns must not be papered over with column_N names
        on_bad_row: :raise,
        chunk_size: nil,
        verbose: :quiet,
      )
      reader = Reader.new(@path, reader_options)
      reader.process # prove every existing record parses through the consumer's code path
      {
        headers: reader.headers,
        col_sep: reader.options[:col_sep],
        row_sep: reader.options[:row_sep],
        quote_char: reader.options[:quote_char],
        file_encoding: reader.options[:file_encoding],
      }
    rescue EmptyFileError
      # Extremely small race: file became empty between the size check and the open.
      raise IncompleteRecord, "the file at #{@path} became empty during the pre-check"
    rescue MalformedCSV => e
      raise IncompleteRecord,
            "cannot confirm a complete final record in #{@path} " \
            "(unclosed quoted field or malformed tail): #{e.message}"
    rescue HeaderSizeMismatch => e
      raise IncompatibleColumns.new(
        "existing rows do not match the header in #{@path}: #{e.message}", []
      )
    end

    # Explicit headers let the upstream caller impose a different (but equivalent) column
    # order. The set of columns must match the file exactly.
    def resolve_output_headers(file_headers)
      given = @options[:headers]
      return file_headers.dup if given.nil? || given.empty?

      normalized_given = given.map { |key| key.to_s.to_sym }
      normalized_file = file_headers.map { |key| key.to_s.to_sym }

      if normalized_given.sort != normalized_file.sort
        raise IncompatibleColumns.new(
          "given headers #{given.inspect} do not match the file headers #{file_headers.inspect}",
          normalized_given - normalized_file
        )
      end
      normalized_given
    end

    def passthrough_options
      @given_options.select { |key, _| PASSTHROUGH_WRITER_OPTIONS.include?(key) }
    end

    def append_hash(hash)
      if @new_file_writer
        # New files keep the original Writer semantics, including on-the-fly header discovery.
        @new_file_writer << hash
        return
      end

      ensure_keys_compatible!(hash)
      @row_writer << normalize_to_headers(hash, @headers)
    end

    def ensure_keys_compatible!(hash)
      known = @headers.map { |key| key.to_s.to_sym }
      incoming = hash.keys.map { |key| key.to_s.to_sym }
      unknown = incoming - known
      return if unknown.empty?

      raise IncompatibleColumns.new(
        "row contains keys not present in #{@path}: #{unknown.inspect} " \
        "(file headers: #{@headers.inspect})",
        unknown
      )
    end

    # Re-bind string/symbol keys onto the symbol headers the file actually uses, so the
    # key order of the incoming hash is irrelevant.
    def normalize_to_headers(hash, headers)
      headers.each_with_object({}) do |header, normalized|
        if hash.key?(header)
          normalized[header] = hash[header]
        elsif hash.key?(header.to_s)
          normalized[header] = hash[header.to_s]
        end
      end
    end

    def new_buffer
      StringIO.new
    end

    def same_file?(current, snapshot)
      current.ino == snapshot.ino && current.dev == snapshot.dev
    end

    # --------------------------------------------------------------------------------
    # Byte-level boundary scan
    #
    # Independent of the Reader's record parser: walks the raw bytes and proves where
    # the last complete logical record ends. A record only counts as complete when its
    # closing quote (if any) is present and its row separator follows outside quotes.
    # --------------------------------------------------------------------------------
    def scan_boundaries(col_sep, row_sep, quote_char, file_size)
      bytes = File.binread(@path)
      bom = bytes.start_with?(UTF8_BOM_BYTES)
      position = bom ? UTF8_BOM_BYTES.bytesize : 0

      state = :field_start # :field_start | :in_data | :in_quotes
      field_separators = 0
      header_fields = nil
      data_records = 0
      last_record_end = position
      record_has_bytes = false

      col_bytes = col_sep.b
      row_bytes = row_sep.b
      quote_byte = quote_char.b
      col_size = col_bytes.bytesize
      row_size = row_bytes.bytesize

      while position < bytes.bytesize
        if state != :in_quotes && bytes.byteslice(position, row_size) == row_bytes
          field_count = record_has_bytes ? field_separators + 1 : 0
          if header_fields.nil?
            header_fields = field_count
            raise IncompleteRecord, "no parseable header record found in #{@path}" if field_count.zero?
          elsif field_count.zero?
            # A blank line (or a run of them) after a complete record is not a confirmed
            # logical record: consumers skip blank lines, so appending at EOF would land
            # after a boundary the reader never treats as a record. Refuse rather than guess.
            raise IncompleteRecord,
                  "the tail of #{@path} contains a blank line after the last complete record " \
                  "at byte #{last_record_end}; remove it before appending"
          else
            validate_data_record!(field_count, header_fields, data_records)
            data_records += 1
          end
          position += row_size
          last_record_end = position
          state = :field_start
          field_separators = 0
          record_has_bytes = false
          next
        end

        if state != :in_quotes && bytes.byteslice(position, col_size) == col_bytes
          field_separators += 1
          record_has_bytes = true
          position += col_size
          state = :field_start
          next
        end

        byte = bytes.byteslice(position, 1)
        if byte == quote_byte
          case state
          when :field_start
            state = :in_quotes
          when :in_quotes
            # RFC 4180 doubled quote ("") is a literal quote and stays inside the field.
            if bytes.byteslice(position + 1, 1) == quote_byte
              position += 1
            else
              state = :in_data
            end
          end
          record_has_bytes = true
        elsif state == :field_start
          state = :in_data
          record_has_bytes = true
        end
        position += 1
      end

      if state == :in_quotes
        raise IncompleteRecord,
              "the tail of #{@path} ends inside an unclosed quoted field; " \
              "the last logical record is not finished"
      end

      if last_record_end != file_size
        raise IncompleteRecord,
              "the tail of #{@path} has #{file_size - last_record_end} dangling byte(s) after " \
              "the last complete record at byte #{last_record_end}"
      end

      {
        bom: bom,
        header_fields: header_fields,
        data_records: data_records,
        last_record_end: last_record_end,
      }
    end

    def validate_data_record!(field_count, header_fields, record_index)
      return if field_count == header_fields

      raise IncompatibleColumns.new(
        "record ##{record_index + 1} in #{@path} has #{field_count} fields but the header has " \
        "#{header_fields}", []
      )
    end
  end

  # Convenience wrapper mirroring SmarterCSV.generate.
  #
  #   SmarterCSV.append('metrics.csv') do |csv|
  #     csv << { name: 'Alice', age: 30 }
  #   end
  #
  # Creates the file via SmarterCSV::Writer semantics when it does not exist yet,
  # otherwise verifies the existing boundary and appends complete records.
  def self.append(file_path, options = {}, &block)
    raise ArgumentError, "SmarterCSV.append requires a block" unless block_given?

    appender = Appender.new(file_path, options)
    begin
      yield appender
    ensure
      appender&.finalize
    end
    appender
  end
end
