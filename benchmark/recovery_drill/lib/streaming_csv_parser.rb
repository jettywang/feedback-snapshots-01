# frozen_string_literal: true

# StreamingCsvParser
#
# A byte-offset-aware RFC-4180 CSV parser. It is fed fixed-size byte chunks and
# emits one logical record per row, including rows whose quoted fields span
# multiple physical lines. Every emitted record carries the half-open byte
# span [start_pos, end_pos) of the whole record inside the file/stream, so the
# offsets can be compared against:
#   1. the IO read position (how many bytes the reader has pulled),
#   2. the logical records the parser has handed to the consumer,
#   3. the records the durable writer has actually acknowledged.
#
# The parser deliberately does not use Ruby's CSV class internally: we need the
# physical byte span of each logical record, which CSV does not expose.
class StreamingCsvParser
  Record = Struct.new(:seq, :start_pos, :end_pos, :fields, keyword_init: true) do
    def length
      end_pos - start_pos
    end
  end

  # @param start_seq [Integer] seq assigned to the first emitted record
  # @param start_pos [Integer] byte offset in the source of the first fed byte
  def initialize(start_seq: 0, start_pos: 0)
    # :field unquoted field | :start_quote quote just opened
    # :quoted inside quotes | :quote_cr closing quote seen
    # :row_cr_pending   CR outside quotes ended a record; swallow one optional LF
    # :quote_cr_pending CR inside quotes became a newline; swallow one optional LF
    @state = :field
    @fields = []
    @field = +''
    @record_start = start_pos
    @global_pos = start_pos
    @seq = start_seq
    @row_open = false
  end

  # @param chunk [String] binary-encoded bytes just read from the IO
  # @return [Array<Record>] zero or more completed logical records
  def feed(chunk, _chunk_pos)
    emitted = []
    chunk.each_byte do |byte|
      ch = byte.chr(Encoding::BINARY)
      at = @global_pos
      case @state
      when :field
        case byte
        when 44
          open_row(at)
          end_field
        when 34
          open_row(at)
          @state = :start_quote
        when 13
          emitted << close_row(at) if @row_open
          @state = :row_cr_pending
        when 10
          emitted << close_row(at) if @row_open
        else
          open_row(at)
          @field << ch
        end
      when :start_quote
        if byte == 34
          @state = :quote_cr
        else
          @field << ch
          @state = :quoted
        end
      when :quoted
        case byte
        when 34 then @state = :quote_cr
        when 13
          @field << "\n"
          @state = :quote_cr_pending
        when 10 then @field << "\n"
        else @field << ch
        end
      when :quote_cr
        case byte
        when 34
          @field << '"'
          @state = :quoted
        when 44
          end_field
          @state = :field
        when 13
          emitted << close_row(at)
          @state = :row_cr_pending
        when 10
          emitted << close_row(at)
        else
          @field << ch
          @state = :field
        end
      when :row_cr_pending
        if byte != 10
          @state = :field
          redo_byte(byte, ch, at, emitted)
        end
        # byte == 10: swallowed LF pairing with the preceding CR
      when :quote_cr_pending
        if byte == 10
          # swallowed LF pairing with the in-quote CR
          @state = :quoted
        else
          @state = :quoted
          redo_quoted_byte(byte, ch)
        end
      end
      @global_pos += 1
    end
    emitted
  end

  # Call once at EOF. Emits a final record when the stream did not end with a
  # line separator. An empty trailing line produces nothing.
  # @return [Array<Record>]
  def finish
    emitted = []
    if @row_open
      emitted << close_row(@global_pos)
    end
    emitted
  end

  private

  def open_row(at)
    return if @row_open

    @row_open = true
    @record_start = at
  end

  def close_row(end_pos)
    end_field
    record = Record.new(
      seq: @seq,
      start_pos: @record_start,
      end_pos: end_pos,
      fields: @fields.dup
    )
    @seq += 1
    reset_row
    record
  end

  def reset_row
    @fields = []
    @field = +''
    @row_open = false
  end

  def redo_byte(byte, ch, at, emitted)
    case byte
    when 44
      open_row(at)
      end_field
    when 34
      open_row(at)
      @state = :start_quote
    when 13
      emitted << close_row(at) if @row_open
      @state = :row_cr_pending
    when 10
      emitted << close_row(at) if @row_open
    else
      open_row(at)
      @field << ch
    end
  end

  def redo_quoted_byte(byte, ch)
    case byte
    when 34 then @state = :quote_cr
    when 13
      @field << "\n"
      @state = :quote_cr_pending
    when 10 then @field << "\n"
    else @field << ch
    end
  end

  def end_field
    @fields << @field.dup
    @field.clear
  end
end
