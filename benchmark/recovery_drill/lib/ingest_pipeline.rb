# frozen_string_literal: true

require_relative 'byte_chunker'
require_relative 'streaming_csv_parser'
require_relative 'jsonl_writer'

class InjectedCrash < StandardError; end

# Glues the chunker, offset-aware parser and durable writer together, and
# records the three independent positions the on-call run must compare:
#   io_read_pos     bytes physically pulled off the IO (may run ahead),
#   parser records  logical records emitted (a multiline field is one record),
#   ack_seq         highest sequence the writer has durably confirmed.
class IngestPipeline
  Snapshot = Struct.new(
    :io_read_pos, :last_parsed_seq, :last_parsed_end,
    :in_flight_seqs, :last_ack_seq, keyword_init: true
  )

  attr_reader :events, :crash_snapshot

  def initialize(io, writer, chunk_size:, batch_size:, crash_after_multiline: false)
    @chunker = ByteChunker.new(io, chunk_size)
    @parser = StreamingCsvParser.new
    @writer = writer
    @batch_size = batch_size
    @crash_after_multiline = crash_after_multiline
    @batch = []
    @events = []
    @crash_snapshot = nil
  end

  def run
    until (chunk = @chunker.read_chunk).nil?
      chunk_pos = @chunker.read_pos - chunk.bytesize
      records = @parser.feed(chunk, chunk_pos)
      records.each { |record| handle_record(record) }
      @events << { type: :chunk, io_read_pos: @chunker.read_pos, emitted: records.map(&:seq) }
    end
    @parser.finish.each { |record| handle_record(record) }
    flush_final_batch
    @writer.last_ack_seq
  end

  private

  def handle_record(record)
    hash = {
      'seq' => record.seq,
      'start_pos' => record.start_pos,
      'end_pos' => record.end_pos,
      'fields' => record.fields
    }
    @batch << hash
    @events << {
      type: :record, seq: record.seq,
      start_pos: record.start_pos, end_pos: record.end_pos,
      physical_lines: record.fields.any? { |field| field.include?("\n") }
    }
    return unless @batch.size >= @batch_size

    if @crash_after_multiline && @batch.any? { |item| item['fields'].any? { |field| field.include?("\n") } }
      crash!
    else
      flush_batch
    end
  end

  def crash!
    seqs = @batch.map { |item| item['seq'] }
    @crash_snapshot = Snapshot.new(
      io_read_pos: @chunker.read_pos,
      last_parsed_seq: @batch.last['seq'],
      last_parsed_end: @batch.last['end_pos'],
      in_flight_seqs: seqs,
      last_ack_seq: @writer.last_ack_seq
    )
    @events << { type: :crash, in_flight: seqs, snapshot: @crash_snapshot.to_h }
    @writer.close
    raise InjectedCrash, "consumer stopped after multiline record; batch seqs=#{seqs.inspect} delivered but not acked"
  end

  def flush_final_batch
    flush_batch unless @batch.empty?
  end

  def flush_batch
    seqs = @batch.map { |item| item['seq'] }
    @writer.write_batch(@batch)
    @events << { type: :ack, seqs: seqs, last_ack_seq: @writer.last_ack_seq }
    @batch.clear
  end
end
