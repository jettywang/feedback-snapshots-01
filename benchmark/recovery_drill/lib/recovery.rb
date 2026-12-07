# frozen_string_literal: true

require_relative 'byte_chunker'
require_relative 'streaming_csv_parser'
require_relative 'jsonl_writer'
require_relative 'ground_truth'

# Seekable-file recovery: reopen the same file and seek to the byte where the
# next unacknowledged logical record begins. The durable writer stored each
# confirmed record's span; the next record's start offset is resolved from the
# full-file offset table (the stored end_pos excludes the row separator).
class SeekableRecovery
  Result = Struct.new(:resume_offset, :resume_from_seq, :written_seqs, :open_question, keyword_init: true)

  def self.run(file_path, writer, chunk_size:, batch_size:)
    acked = JsonlWriter.read_all(writer.path)
    span_table = GroundTruth.offsets(file_path, StreamingCsvParser)
    if acked.empty?
      resume_offset = 0
      resume_from_seq = 0
    else
      last = acked.last
      resume_from_seq = last.fetch('seq') + 1
      resume_offset = span_table.fetch(resume_from_seq).fetch(:start_pos)
    end

    io = File.open(file_path, 'rb')
    io.seek(resume_offset, IO::SEEK_SET)
    chunker = ByteChunker.new(io, chunk_size)
    parser = StreamingCsvParser.new(start_seq: resume_from_seq, start_pos: resume_offset)
    batch = []
    until (chunk = chunker.read_chunk).nil?
      parser.feed(chunk, chunker.read_pos - chunk.bytesize).each do |record|
        batch << record_hash(record)
        if batch.size >= batch_size
          writer.write_batch(batch)
          batch.clear
        end
      end
    end
    parser.finish.each do |record|
      batch << record_hash(record)
    end
    writer.write_batch(batch) unless batch.empty?
    writer.close
    io.close

    Result.new(
      resume_offset: resume_offset,
      resume_from_seq: resume_from_seq,
      written_seqs: JsonlWriter.read_all(writer.path).map { |item| item['seq'] },
      open_question: nil
    )
  end

  def self.record_hash(record)
    {
      'seq' => record.seq,
      'start_pos' => record.start_pos,
      'end_pos' => record.end_pos,
      'fields' => record.fields
    }
  end
end

# Forward-only stream recovery. A stream cannot seek, so the only durable
# resume token is the ack sequence stored by the writer.
#
# replayable: the stream can be re-opened from its start and replayed; records
# at or before last_ack_seq are skipped by sequence (idempotent re-delivery).
#
# not replayable: re-opening is impossible. If no external resume token was
# registered with the ack, the byte offset cannot be determined and is left as
# an open question instead of guessing.
class StreamRecovery
  Result = Struct.new(:mode, :resume_offset, :resume_from_seq, :written_seqs, :open_question, keyword_init: true)

  def self.run(stream_io, writer, chunk_size:, batch_size:, replayable:, external_token: nil)
    acked = JsonlWriter.read_all(writer.path)
    last_ack_seq = acked.empty? ? -1 : acked.last.fetch('seq')
    resume_from_seq = last_ack_seq + 1

    unless replayable
      return Result.new(
        mode: :forward_only_not_replayable,
        resume_offset: nil,
        resume_from_seq: nil,
        written_seqs: acked.map { |item| item['seq'] },
        open_question:
          'stream cannot seek or replay; no durable byte offset registered for seq ' \
          "#{resume_from_seq} (token=#{external_token.inspect})"
      )
    end

    chunker = ByteChunker.new(stream_io, chunk_size)
    parser = StreamingCsvParser.new
    batch = []
    drain = lambda do |records|
      records.each do |record|
        next if record.seq <= last_ack_seq

        batch << SeekableRecovery.record_hash(record)
        next unless batch.size >= batch_size

        writer.write_batch(batch)
        batch.clear
      end
    end

    until (chunk = chunker.read_chunk).nil?
      drain.call(parser.feed(chunk, chunker.read_pos - chunk.bytesize))
    end
    drain.call(parser.finish)
    writer.write_batch(batch) unless batch.empty?
    writer.close

    Result.new(
      mode: :forward_only_replayable,
      resume_offset: 0,
      resume_from_seq: resume_from_seq,
      written_seqs: JsonlWriter.read_all(writer.path).map { |item| item['seq'] },
      open_question: nil
    )
  end
end
