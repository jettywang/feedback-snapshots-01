# frozen_string_literal: true

require 'tempfile'
require 'json'
require 'stringio'

RSpec.describe 'SmarterCSV encoding evidence (encoding_evidence: true)' do
  # Forward-only source shaped like the repo's NonSeekableIO fixtures: raw
  # bytes with encoding metadata but no rewind/pos/seek.
  class ForwardOnlyEvidenceIO
    def initialize(raw_bytes, external_encoding = 'UTF-8')
      @io = StringIO.new(raw_bytes.b)
      @external_encoding = Encoding.find(external_encoding)
    end

    def read(num_bytes = nil)
      @io.read(num_bytes)
    end

    def gets(sep = $/, _limit = nil)
      @io.gets(sep)
    end

    def readline(sep = $/)
      @io.readline(sep)
    end

    def each_char(&block)
      @io.each_char(&block)
    end

    def eof?
      @io.eof?
    end

    def close
      nil
    end

    def external_encoding
      @external_encoding
    end

    def internal_encoding
      nil
    end
  end

  let(:logical_csv) do
    [
      %w[supplier_id batch_no material remark],
      ['SUP-001', 'PC-20261208-01', '铜接头', '华东仓补货（加急）'],
      ['SUP-002', 'PC-20261208-02', '密封圈', '质检合格'],
    ].map { |row| row.join(',') }.join("\n") + "\n"
  end
  let(:utf8_bom_bytes) { "\xEF\xBB\xBF".b + logical_csv.encode('UTF-8').b }
  let(:gb18030_bytes) { logical_csv.encode('GB18030').b }

  def with_binary_tempfile(bytes)
    tempfile = Tempfile.new(['encoding_evidence', '.csv'])
    tempfile.binmode
    tempfile.write(bytes)
    tempflush = tempfile.flush
    yield tempfile.path
  ensure
    tempfile.close
    tempfile.unlink
  end

  def evidence_for(path_or_io, options = {})
    reader = SmarterCSV::Reader.new(path_or_io, options.merge(encoding_evidence: true, verbose: :quiet))
    rows = reader.process
    [rows, reader.encoding_evidence, reader]
  end

  def data_record(evidence, row_index)
    evidence[:records].find { |record| record[:role] == :data && record[:row_index] == row_index }
  end

  def field(record, name)
    record[:fields].find { |field| field[:name] == name }
  end

  describe 'option contract' do
    it 'is opt-in: without encoding_evidence the reader report is nil' do
      reader = SmarterCSV::Reader.new(StringIO.new("a,b\n1,2\n"), verbose: :quiet)
      reader.process
      expect(reader.encoding_evidence).to be_nil
    end

    it 'rejects non-boolean values' do
      expect do
        SmarterCSV.process(StringIO.new("a\n1\n"), encoding_evidence: 'yes', verbose: :quiet)
      end.to raise_error(SmarterCSV::ValidationError, /encoding_evidence/)
    end

    it 'exposes the report through SmarterCSV.encoding_evidence after a class call' do
      SmarterCSV.process(StringIO.new("a,b\n1,2\n"), encoding_evidence: true, verbose: :quiet)
      expect(SmarterCSV.encoding_evidence).not_to be_nil
      expect(SmarterCSV.encoding_evidence[:coordinate_convention]).to include('byte_offsets')
    end

    it 'clears the class-level evidence on a later ordinary call' do
      SmarterCSV.process(StringIO.new("a\n1\n"), encoding_evidence: true, verbose: :quiet)
      expect(SmarterCSV.encoding_evidence).not_to be_nil
      SmarterCSV.process(StringIO.new("a\n1\n"), verbose: :quiet)
      expect(SmarterCSV.encoding_evidence).to be_nil
    end

    it 'produces JSON-serializable evidence for a healthy UTF-8 read' do
      with_binary_tempfile(utf8_bom_bytes) do |path|
        _rows, evidence = evidence_for(path)
        parsed = JSON.parse(JSON.generate(evidence))
        expect(parsed['encoding']['basis']).to eq('bom_signature')
        expect(parsed['records'].size).to eq(3) # header + 2 data rows
      end
    end
  end

  describe 'UTF-8 archive with BOM (normal automatic/default read)' do
    it 'records BOM evidence and byte coordinates anchored after the BOM' do
      with_binary_tempfile(utf8_bom_bytes) do |path|
        rows, evidence = evidence_for(path)

        expect(rows.map { |row| row[:remark] }).to eq(['华东仓补货（加急）', '质检合格'])

        encoding = evidence[:encoding]
        expect(encoding[:basis]).to eq(:bom_signature)
        expect(encoding[:effective_source_encoding]).to eq('UTF-8')
        expect(encoding[:bom]).to include(
          present: true,
          bytes_hex: 'efbbbf',
          bytesize: 3,
          encoding: 'UTF-8',
          range: [0, 3]
        )

        header = evidence[:records].first
        expect(header[:role]).to eq(:header)
        expect(header[:byte_start]).to eq(3) # BOM occupies [0, 3)
        expect(File.binread(path).byteslice(header[:byte_start],
                                           header[:byte_end] - header[:byte_start])).to start_with('supplier_id,')

        first = data_record(evidence, 0)
        expect(first[:byte_start]).to eq(40)
        expect(first[:byte_end]).to eq(101)
        expect(evidence[:records].last[:byte_end]).to eq(utf8_bom_bytes.bytesize) # tiles to EOF

        remark = field(first, 'remark')
        expect(remark[:byte_start]).to eq(73)
        expect(remark[:byte_end]).to eq(100)
        expect(remark[:bytesize]).to eq('华东仓补货（加急）'.encode('UTF-8').bytesize)

        fragment = File.binread(path).byteslice(remark[:byte_start], remark[:byte_end] - remark[:byte_start])
        expect(fragment.dup.force_encoding('UTF-8')).to eq('华东仓补货（加急）')
        expect(remark[:output_value]).to eq('华东仓补货（加急）')
      end
    end
  end

  describe 'GB18030 archive without BOM (explicit encoding read)' do
    it 'records the explicit basis and relocates the same logical table at different bytes' do
      with_binary_tempfile(gb18030_bytes) do |path|
        rows, evidence = evidence_for(path, file_encoding: 'gb18030')

        expect(rows.map { |row| row[:remark] }).to eq(['华东仓补货（加急）', '质检合格'])

        encoding = evidence[:encoding]
        expect(encoding[:basis]).to eq(:explicit_option)
        expect(encoding[:requested_option]).to eq('gb18030')
        expect(encoding[:effective_source_encoding]).to eq('GB18030')
        expect(encoding[:bom]).to be_nil

        header = evidence[:records].first
        expect(header[:byte_start]).to eq(0)
        expect(header[:byte_end]).to eq(37)

        first = data_record(evidence, 0)
        remark = field(first, 'remark')
        expect(remark[:byte_start]).to eq(67)
        expect(remark[:byte_end]).to eq(85)
        expect(remark[:bytesize]).to eq('华东仓补货（加急）'.encode('GB18030').bytesize)

        fragment = File.binread(path).byteslice(remark[:byte_start], remark[:byte_end] - remark[:byte_start])
        decoded = fragment.dup.force_encoding('GB18030').encode('UTF-8')
        expect(decoded).to eq('华东仓补货（加急）')
        expect(remark[:output_value]).to eq('华东仓补货（加急）')
        expect(evidence[:records].last[:byte_end]).to eq(gb18030_bytes.bytesize)
      end
    end

    it 'decodes to the same table as the UTF-8 BOM archive while reporting different ranges' do
      with_binary_tempfile(utf8_bom_bytes) do |a_path|
        with_binary_tempfile(gb18030_bytes) do |b_path|
          a_rows, a_ev = evidence_for(a_path)
          b_rows, b_ev = evidence_for(b_path, file_encoding: 'gb18030')

          expect(a_rows).to eq(b_rows)

          a_remark = field(data_record(a_ev, 0), 'remark')
          b_remark = field(data_record(b_ev, 0), 'remark')
          expect([a_remark[:byte_start], a_remark[:byte_end]]).not_to eq([b_remark[:byte_start], b_remark[:byte_end]])
          # UTF-8 BOM prefix + 3-byte CJK vs GB18030 2-byte CJK shifts the window.
          expect(b_remark[:bytesize]).to be < a_remark[:bytesize]
          expect(a_ev[:encoding][:bom][:bytesize]).to eq(3)
          expect(b_ev[:encoding][:bom]).to be_nil
        end
      end
    end
  end

  describe 'non-seekable forward-only source' do
    it 'reports the same coordinates as the seekable file path (BOM prefix corrected)' do
      with_binary_tempfile(utf8_bom_bytes) do |path|
        _file_rows, file_evidence = evidence_for(path)

        io = ForwardOnlyEvidenceIO.new(utf8_bom_bytes, 'UTF-8')
        stream_rows, stream_evidence = evidence_for(io)

        expect(stream_rows).to eq(_file_rows)
        expect(stream_evidence[:input][:seekable]).to be false
        expect(stream_evidence[:input][:wrapped_peekable]).to be true

        file_ranges = file_evidence[:records].map { |r| [r[:byte_start], r[:byte_end]] }
        stream_ranges = stream_evidence[:records].map { |r| [r[:byte_start], r[:byte_end]] }
        expect(stream_ranges).to eq(file_ranges)

        remark = field(data_record(stream_evidence, 0), 'remark')
        fragment = utf8_bom_bytes.byteslice(remark[:byte_start], remark[:byte_end] - remark[:byte_start])
        expect(fragment.dup.force_encoding('UTF-8')).to eq(stream_rows[0][:remark])
      end
    end
  end

  describe 'chunked and Enumerable entry points' do
    it 'collects evidence for every row in chunked mode' do
      with_binary_tempfile(utf8_bom_bytes) do |path|
        chunks = SmarterCSV.process(path, chunk_size: 1, encoding_evidence: true, verbose: :quiet)
        expect(chunks.size).to eq(2)
        expect(SmarterCSV.encoding_evidence[:totals][:data_rows]).to eq(2)
      end
    end

    it 'collects evidence through Reader#each' do
      with_binary_tempfile(gb18030_bytes) do |path|
        reader = SmarterCSV::Reader.new(path, file_encoding: 'gb18030', encoding_evidence: true, verbose: :quiet)
        seen = []
        reader.each { |row| seen << row[:remark] }
        expect(seen).to eq(['华东仓补货（加急）', '质检合格'])
        expect(reader.encoding_evidence[:totals][:data_rows]).to eq(2)
      end
    end
  end

  describe 'multiline quoted records' do
    it 'spans the stitched physical lines and still relocates the multibyte field' do
      csv = "id,note\n1,\"line一\nline二\"\n2,ok\n".encode('UTF-8').b
      with_binary_tempfile(csv) do |path|
        rows, evidence = evidence_for(path)
        expect(rows.first[:note]).to eq("line一\nline二")

        record = data_record(evidence, 0)
        expect(record[:physical_ranges].size).to eq(2)
        expect(record[:byte_end]).to be > record[:physical_ranges].first[:end]

        note = field(record, 'note')
        fragment = File.binread(path).byteslice(note[:byte_start], note[:byte_end] - note[:byte_start])
        expect(fragment.dup.force_encoding('UTF-8')).to eq("line一\nline二")
      end
    end
  end

  describe 'non-invasiveness' do
    it 'returns identical rows with and without evidence enabled' do
      with_binary_tempfile(gb18030_bytes) do |path|
        plain = SmarterCSV.process(path, file_encoding: 'gb18030', verbose: :quiet)
        evidenced, _evidence = evidence_for(path, file_encoding: 'gb18030')
        expect(evidenced).to eq(plain)
      end
    end
  end
end
