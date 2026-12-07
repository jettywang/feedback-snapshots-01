# frozen_string_literal: true

module SmarterCSV
  # Optional forensic provenance for a SmarterCSV read.
  #
  # Enable it with the `encoding_evidence: true` option. The Reader then keeps a
  # `SmarterCSV::EncodingEvidence::Recorder` and exposes its report through
  # `Reader#encoding_evidence` (and, for the class-level APIs,
  # `SmarterCSV.encoding_evidence` after the call).
  #
  # The report answers the retrospective questions the plain decoded table
  # cannot:
  #   * which encoding was actually used to turn the original bytes into the
  #     table, and on what basis (an explicit `file_encoding:` option, a BOM
  #     signature, or the built-in UTF-8 default);
  #   * which BOM signature (if any) was present at byte 0 and stripped;
  #   * where each taken record — and each field — sits in the ORIGINAL input,
  #     expressed as 0-based half-open byte ranges `[byte_start, byte_end)`.
  #
  # Coordinates are byte offsets from the first byte of the original source
  # (the supplier archive on disk, or the first byte emitted by a stream).
  # They are never character offsets and never offsets into the transcoded
  # UTF-8 result, so two archives that decode to the same table still show
  # different ranges when their encodings (or BOM prefixes) differ.
  #
  # The recorder is a passive observer: it sees the same physical lines the
  # Reader consumes and runs its own byte-level CSV field scan on the raw
  # bytes, so multibyte encodings (UTF-8, GB18030, ...) cannot shift the
  # offsets. It never changes parsed rows.
  module EncodingEvidence
    # Single canonical coordinate statement used by every report and the
    # forensic write-up.
    COORDINATE_CONVENTION = 'zero_based_half_open_byte_offsets_from_original_source_start'
    SCHEMA_VERSION = 1

    # Standard BOM signatures, ordered longest first so UTF-32 is matched
    # before UTF-16 and UTF-8. Kept in sync with the BOM handling in
    # file_io.rb / peekable_io.rb; this table additionally carries the
    # evidence metadata (declared encoding + hex + range).
    BOM_SIGNATURES = [
      { bytes: "\x00\x00\xFE\xFF".b, encoding: 'UTF-32BE', label: 'UTF-32 big-endian BOM' },
      { bytes: "\xFF\xFE\x00\x00".b, encoding: 'UTF-32LE', label: 'UTF-32 little-endian BOM' },
      { bytes: "\xEF\xBB\xBF".b,      encoding: 'UTF-8',    label: 'UTF-8 BOM' },
      { bytes: "\xFE\xFF".b,          encoding: 'UTF-16BE', label: 'UTF-16 big-endian BOM' },
      { bytes: "\xFF\xFE".b,          encoding: 'UTF-16LE', label: 'UTF-16 little-endian BOM' },
    ].freeze

    # Returns BOM evidence for the leading bytes of +raw+, or nil when the
    # bytes do not start with a known BOM. The returned hash is JSON-safe.
    def self.detect_bom(raw)
      return nil if raw.nil?

      raw_bytes = raw.b
      BOM_SIGNATURES.each do |signature|
        bom_bytes = signature[:bytes]
        next unless raw_bytes.start_with?(bom_bytes)

        return {
          present: true,
          bytes_hex: bom_bytes.unpack1('H*'),
          bytesize: bom_bytes.bytesize,
          encoding: signature[:encoding],
          label: signature[:label],
          range: [0, bom_bytes.bytesize],
        }
      end
      nil
    end

    # Byte-level CSV field-range scan.
    #
    # +raw+ must be the record bytes as ASCII-8BIT with the trailing row
    # separator already removed. Returns an Array of Hashes, one per field in
    # column order:
    #   { index:, name: nil, token_start:, token_end:, content_start:, content_end:, bytesize: }
    # All offsets are relative to +raw+. `token_*` covers the raw CSV token
    # including surrounding quotes; `content_*` covers the unquoted content
    # (doubled quotes are treated as an escaped quote and skipped, so a quoted
    # field containing `""` reports the inner byte span rather than an
    # unescaped value — the forensic fragment comparison in that case must
    # account for CSV unescaping).
    #
    # Exact for the ASCII-compatible single-byte `col_sep`/`quote_char`
    # configuration SmarterCSV defaults to and the supplier archives use.
    # Record-level ranges stay exact for any separator; field ranges for
    # exotic multibyte separators are outside this scanner's contract.
    def self.scan_field_ranges(raw, col_sep, quote_char)
      data = raw.b
      sep_byte = col_sep.to_s.b.getbyte(0)
      quote_byte = quote_char.to_s.b.getbyte(0)
      size = data.bytesize

      fields = []
      field_start = 0
      content_start = 0
      content_end = nil
      in_quotes = false
      index = 0

      finish_field = lambda do |token_end|
        end_offset = content_end || token_end
        fields << {
          index: index,
          token_start: field_start,
          token_end: token_end,
          content_start: content_start,
          content_end: end_offset,
          bytesize: end_offset - content_start,
        }
        index += 1
      end

      i = 0
      while i < size
        byte = data.getbyte(i)

        if in_quotes
          if byte == quote_byte
            if i + 1 < size && data.getbyte(i + 1) == quote_byte
              i += 2 # doubled quote ("") is an escaped literal quote
              next
            end
            content_end = i # closing quote is not part of the content
            in_quotes = false
            i += 1
            next
          end
          i += 1
          next
        end

        if byte == quote_byte && i == field_start
          # A quote only opens a quoted field at the token boundary.
          in_quotes = true
          content_start = i + 1
          content_end = nil
          i += 1
        elsif byte == sep_byte
          finish_field.call(i)
          i += 1
          field_start = i
          content_start = i
          content_end = nil
        else
          i += 1
        end
      end

      finish_field.call(size)
      fields
    end

    # Collects the evidence for one Reader run. A new Recorder is created per
    # Reader; all methods are driven from the Reader's parse loop.
    class Recorder
      def initialize(options, explicit_file_encoding:)
        @options = options
        @explicit_file_encoding = explicit_file_encoding
        @tracing = false
        # Source bytes consumed BEFORE the traced parse phase but absent from
        # the lines observed in it (e.g. a BOM stripped inside PeekableIO#peek
        # while filling the replay buffer). Added to every reported offset.
        @phase_base = 0
        @cursor = 0
        @records = []
        @current = nil
        @bom = nil
        @input_meta = {}
        @separator_meta = {}
      end

      def tracing?
        @tracing
      end

      def set_input_meta(meta)
        @input_meta.merge!(meta)
      end

      def set_separator_meta(meta)
        @separator_meta.merge!(meta)
      end

      # Records a BOM that PeekableIO stripped from the raw peek buffer. The
      # BOM bytes were consumed from the source but will never appear in a
      # line handed to the parse loop, so the coordinate base skips them.
      def note_stream_bom!(bom_info)
        return unless bom_info
        @bom ||= bom_info
        @phase_base = bom_info[:bytesize]
      end

      # Starts coordinate accounting at the parse phase (after all
      # auto-detection rewinds/replays have finished).
      def begin_phase!
        @tracing = true
        @cursor = 0
      end

      def start_record!(role)
        @current = { role: role, parts: [], spans: [] }
      end

      # Observes one physical line exactly as returned by the IO layer, in
      # its original source bytes (callers pass `line.b` before encoding
      # conversion / BOM removal). Returns the global [start, end) span.
      def observe_physical_line!(raw_bytes)
        return nil unless @tracing

        raw = raw_bytes.to_s.b
        span_start = @phase_base + @cursor
        @cursor += raw.bytesize
        span_end = @phase_base + @cursor
        span = { start: span_start, end: span_end, bytesize: raw.bytesize }

        if @bom.nil? && @cursor == raw.bytesize && @phase_base.zero?
          detected = EncodingEvidence.detect_bom(raw)
          @bom = detected if detected
        end

        if @current
          @current[:spans] << span
          @current[:parts] << raw
        end
        span
      end

      # Closes the header logical record (one physical line, or a stitched
      # quoted header spanning several).
      def finish_header!(headers, csv_line_number:, file_line_number:)
        record = build_record(:header, headers, nil, csv_line_number, file_line_number)
        @records << record
        @current = nil
        record
      end

      # Closes a successfully parsed data row. +row_hash+ is the final
      # transformed hash; +headers+ is the Reader's current header array.
      def finish_data_record!(row_hash, headers, csv_line_number:, file_line_number:)
        record = build_record(:data, headers, row_hash, csv_line_number, file_line_number)
        record[:row_index] = data_row_count
        @records << record
        @current = nil
        record
      end

      # A physical logical record that was consumed but not taken as a row
      # (comment line, nil/empty hash). Its bytes still advanced the cursor.
      def finish_skipped!(_reason)
        @current = nil
      end

      # A row that failed parsing and was routed to the bad-row handler.
      def finish_bad_record!(error = nil, csv_line_number: nil, file_line_number: nil)
        if @current
          spans = @current[:spans]
          @records << {
            role: :bad_row,
            taken: false,
            csv_line_number: csv_line_number,
            file_line_number: file_line_number,
            byte_start: spans.first && spans.first[:start],
            byte_end: spans.last && spans.last[:end],
            physical_ranges: spans,
            error_class: error && error.class.name,
            error_message: error && error.message,
          }
        end
        @current = nil
      end

      # The JSON-safe evidence report for the whole run.
      def to_h
        {
          schema_version: SCHEMA_VERSION,
          coordinate_convention: COORDINATE_CONVENTION,
          coordinate_unit: 'byte',
          input: @input_meta,
          encoding: encoding_summary,
          separators: @separator_meta,
          records: @records,
          totals: {
            records: @records.size,
            header_records: @records.count { |record| record[:role] == :header },
            data_rows: @records.count { |record| record[:role] == :data },
            bad_rows: @records.count { |record| record[:role] == :bad_row },
            bytes_traced: @phase_base + @cursor,
          },
        }
      end

      private

      def data_row_count
        @records.count { |record| record[:role] == :data }
      end

      def encoding_summary
        requested = @options[:file_encoding].to_s
        external, internal = requested.split(':', 2)

        if @explicit_file_encoding
          basis = :explicit_option
          detail = "caller explicitly passed file_encoding: #{requested.inspect}; " \
                    'SmarterCSV opened/decoded with that encoding'
          effective = canonical_encoding_name(external)
        elsif @bom
          basis = :bom_signature
          detail = 'no explicit file_encoding; the leading BOM signature ' \
                   "#{@bom[:bytes_hex]} (#{@bom[:label]}) determines the source encoding"
          effective = @bom[:encoding]
        else
          basis = :default_option
          detail = 'no explicit file_encoding and no BOM; SmarterCSV uses its ' \
                   "default file_encoding 'utf-8'. SmarterCSV auto-detects " \
                   'separators and strips BOMs but does not sniff text encodings, ' \
                   'so a non-UTF-8 archive must pass file_encoding explicitly'
          effective = 'UTF-8'
        end

        {
          requested_option: requested,
          requested_external_encoding: external,
          requested_internal_encoding: internal,
          effective_source_encoding: effective,
          decoded_table_encoding: Encoding::UTF_8.name,
          basis: basis,
          basis_detail: detail,
          library_performs_content_encoding_detection: false,
          bom: @bom,
        }
      end

      def canonical_encoding_name(name)
        return name.to_s if name.nil? || name.empty?

        Encoding.find(name).name
      rescue ArgumentError
        name.to_s
      end

      def build_record(role, headers, row_hash, csv_line_number, file_line_number)
        spans = @current ? @current[:spans] : []
        raw_record = @current ? @current[:parts].join : ''.b

        # A BOM is part of the first physical line's raw bytes on the seekable
        # / direct-IO path. It is registered as its own evidence range and
        # excluded from the header record's content coordinates.
        bom_prefix = 0
        if @records.none? && (bom_info = EncodingEvidence.detect_bom(raw_record))
          @bom ||= bom_info
          bom_prefix = bom_info[:bytesize]
        end

        record_start = spans.empty? ? nil : spans.first[:start] + bom_prefix
        record_end = spans.empty? ? nil : spans.last[:end]

        scannable = raw_record.b.byteslice(bom_prefix..-1) || ''.b
        row_sep = @options[:row_sep].to_s.b
        if !row_sep.empty? && scannable.end_with?(row_sep)
          scannable = scannable.byteslice(0, scannable.bytesize - row_sep.bytesize)
        end

        col_sep = @options[:col_sep].nil? ? ',' : @options[:col_sep].to_s
        quote_char = @options[:quote_char].nil? ? '"' : @options[:quote_char].to_s
        scanned = EncodingEvidence.scan_field_ranges(scannable, col_sep, quote_char)
        header_names = Array(headers).map { |header| header.nil? ? nil : header.to_s }

        fields = scanned.map do |field|
          header_name = header_names[field[:index]] || "column_#{field[:index] + 1}"
          field_evidence = {
            index: field[:index],
            name: header_name,
            byte_start: record_start.nil? ? nil : record_start + field[:content_start],
            byte_end: record_start.nil? ? nil : record_start + field[:content_end],
            bytesize: field[:bytesize],
            token_byte_start: record_start.nil? ? nil : record_start + field[:token_start],
            token_byte_end: record_start.nil? ? nil : record_start + field[:token_end],
          }

          if row_hash
            key = Array(headers)[field[:index]]
            value = if key && row_hash.key?(key)
                      row_hash[key]
                    elsif row_hash.key?(header_name.to_sym)
                      row_hash[header_name.to_sym]
                    elsif row_hash.key?(header_name)
                      row_hash[header_name]
                    end
            field_evidence[:output_value] = value if key || row_hash.key?(header_name.to_sym) || row_hash.key?(header_name)
          end
          field_evidence
        end

        {
          role: role,
          taken: true,
          csv_line_number: csv_line_number,
          file_line_number: file_line_number,
          byte_start: record_start,
          byte_end: record_end,
          byte_length: record_start.nil? || record_end.nil? ? nil : record_end - record_start,
          coordinate_convention: COORDINATE_CONVENTION,
          physical_ranges: spans,
          fields: fields,
        }
      end
    end
  end
end
