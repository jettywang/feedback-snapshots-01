# frozen_string_literal: true

# Standalone smoke test for benchmark/recovery_drill. Run directly:
#   rspec benchmark/recovery_drill/spec/recovery_drill_spec.rb
# It deliberately avoids the repo's spec_helper (no bundler/pry dependency).

require 'csv'
require 'fileutils'
require 'tmpdir'
require 'stringio'

LIB = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(LIB)
require 'streaming_csv_parser'
require 'byte_chunker'
require 'jsonl_writer'
require 'ingest_pipeline'
require 'ground_truth'
require 'recovery'

CSV_FIXTURE = [
  'id,name,note',
  '1,alice,plain note',
  "2,bob,\"line A\nline B\"",
  '3,carol,another plain row',
  "4,dave,\"first\nsecond\nthird\"",
  '5,erin,last plain row'
].join("\n") + "\n"

RSpec.describe StreamingCsvParser do
  def parse(data, chunk_size: 16, start_seq: 0, start_pos: 0)
    parser = described_class.new(start_seq: start_seq, start_pos: start_pos)
    io = StringIO.new(start_pos.zero? ? data : data.byteslice(start_pos..))
    chunker = ByteChunker.new(io, chunk_size)
    emitted = []
    until (chunk = chunker.read_chunk).nil?
      emitted.concat(parser.feed(chunk, chunker.read_pos - chunk.bytesize))
    end
    emitted.concat(parser.finish)
  end

  it 'matches CSV.parse including fields spanning physical lines' do
    records = parse(CSV_FIXTURE)
    expect(records.map(&:fields)).to eq(CSV.parse(CSV_FIXTURE))
    expect(records.size).to eq(6)
  end

  it 'exposes half-open byte spans covering each record without overlap' do
    records = parse(CSV_FIXTURE)
    records.each_cons(2) do |record, following|
      expect(following.start_pos).to be >= record.end_pos
    end
    multiline = records.find { |record| record.fields.any? { |field| field.include?("\n") } }
    expect(multiline.fields.last).to eq("line A\nline B")
    raw = CSV_FIXTURE.byteslice(multiline.start_pos, multiline.length)
    expect(raw).to start_with('2,bob')
  end

  it 'honours start_seq/start_pos when resuming mid-file' do
    offset_table = GroundTruth.offsets(CSV_FIXTURE, described_class)
    offset = offset_table.fetch(2).fetch(:start_pos)
    records = parse(CSV_FIXTURE, start_seq: 2, start_pos: offset)
    expect(records.first.seq).to eq(2)
    expect(records.first.start_pos).to eq(offset)
    expect(records.map(&:fields)).to eq(CSV.parse(CSV_FIXTURE)[2..])
  end

  it 'handles CRLF and quoted CR without emitting phantom empty rows' do
    crlf = "a,b\r\n1,\"x\r\ny\"\r\n2,z\r\n"
    records = parse(crlf, chunk_size: 5)
    expect(records.map(&:fields)).to eq([%w[a b], ['1', "x\ny"], ['2', 'z']])
  end

  it 'treats escaped quotes correctly' do
    data = "id,text\n1,\"he said \"\"hi\"\"\"\n"
    records = parse(data, chunk_size: 7)
    expect(records.map(&:fields)).to eq([%w[id text], ['1', 'he said "hi"']])
  end

  it 'emits the final record without a trailing newline and keeps empty fields' do
    records = parse("a,b,c\n1,,3")
    expect(records.map(&:fields)).to eq([%w[a b c], ['1', '', '3']])
  end

  it 'does not emit a phantom row for a lone trailing LF' do
    expect(parse("a,b\n1,2\n").map(&:fields)).to eq([%w[a b], %w[1 2]])
  end

  it 'parses identically across every chunk size from 1 byte upward' do
    reference = CSV.parse(CSV_FIXTURE)
    (1..CSV_FIXTURE.bytesize).each do |size|
      expect(parse(CSV_FIXTURE, chunk_size: size).map(&:fields)).to eq(reference)
    end
  end
end

RSpec.describe 'crash and recovery drill' do
  let(:work) { Dir.mktmpdir('recovery_drill') }
  let(:csv_path) { File.join(work, 'input.csv') }
  let(:sink_path) { File.join(work, 'sink.jsonl') }

  before { File.binwrite(csv_path, CSV_FIXTURE) }
  after { FileUtils.rm_rf(work) }

  def run_crash
    writer = JsonlWriter.new(sink_path)
    io = File.open(csv_path, 'rb')
    pipeline = IngestPipeline.new(io, writer, chunk_size: 32, batch_size: 2,
                                            crash_after_multiline: true)
    expect { pipeline.run }.to raise_error(InjectedCrash)
    io.close unless io.closed?
    pipeline
  end

  it 'records three independent positions and never acks the in-flight batch' do
    pipeline = run_crash
    snapshot = pipeline.crash_snapshot
    durable = JsonlWriter.read_all(sink_path)

    expect(snapshot.last_ack_seq).to eq(1)
    expect(snapshot.in_flight_seqs).to eq([2, 3])
    expect(snapshot.last_parsed_seq).to eq(3)
    expect(snapshot.io_read_pos).to be >= snapshot.last_parsed_end
    expect(durable.map { |row| row['seq'] }).to eq([0, 1])
  end

  it 'seekable recovery resumes at the next record start with no gaps or dupes' do
    run_crash
    truth = GroundTruth.read(csv_path)
    writer = JsonlWriter.new(sink_path)
    result = SeekableRecovery.run(csv_path, writer, chunk_size: 32, batch_size: 2)

    expect(result.resume_offset).to eq(GroundTruth.offsets(csv_path, StreamingCsvParser).fetch(2).fetch(:start_pos))
    expect(result.resume_from_seq).to eq(2)
    rows = JsonlWriter.read_all(sink_path)
    expect(rows.map { |row| row['seq'] }).to eq(truth.map(&:seq))
    expect(rows.map { |row| row['fields'] }).to eq(truth.map(&:fields))
  end

  it 'replayable forward-only stream skips acked seqs and finishes the table' do
    run_crash
    truth = GroundTruth.read(csv_path)
    writer = JsonlWriter.new(sink_path)
    stream = ForwardOnlyIO.new(File.open(csv_path, 'rb'))
    result = StreamRecovery.run(stream, writer, chunk_size: 32, batch_size: 2,
                                        replayable: true)
    expect(result.open_question).to be_nil
    rows = JsonlWriter.read_all(sink_path)
    expect(rows.map { |row| row['seq'] }).to eq(truth.map(&:seq))
  end

  it 'non-replayable stream leaves the offset as an open question' do
    run_crash
    writer = JsonlWriter.new(sink_path)
    stream = ForwardOnlyIO.new(File.open(csv_path, 'rb'))
    result = StreamRecovery.run(stream, writer, chunk_size: 32, batch_size: 2,
                                        replayable: false)
    expect(result.resume_offset).to be_nil
    expect(result.open_question).to include('stream')
    expect(result.written_seqs).to eq([0, 1])
  end

  it 'ForwardOnlyIO refuses seek' do
    stream = ForwardOnlyIO.new(File.open(csv_path, 'rb'))
    expect { stream.seek(0) }.to raise_error(ForwardOnlyIO::SeekNotSupported)
  end
end
