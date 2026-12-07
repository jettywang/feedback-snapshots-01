# frozen_string_literal: true

# Tests for SmarterCSV::WarningReport — the public, privacy-safe warning summary
# (allowlisted codes + real occurrence counts only) — and for the per-run reset
# of Reader warnings that keeps a reused reader from mixing runs.

require 'stringio'

describe 'SmarterCSV::WarningReport' do
  # Silence stderr during specs without stubbing Kernel#warn (see
  # class_level_warnings_spec.rb for why $stderr replacement is used).
  around do |example|
    original_stderr = $stderr
    $stderr = StringIO.new
    begin
      example.run
    ensure
      $stderr = original_stderr
    end
  end

  # Two in-memory files. file_one is binary-tagged, so every run records
  # :utf8_missing_binary_mode (an allowlisted code); file_two is clean UTF-8
  # and records nothing.
  let(:file_one) { "name,age\nAlice,30\nBob,25\nCarol,41\nDave,29\n".b }
  let(:file_two) { "sku,qty\nA-1,10\nB-2,20\n" }

  def import(content, **options)
    reader = SmarterCSV::Reader.new(StringIO.new(content), options)
    reader.process
    reader
  end

  # -------------------------------------------------------------------------
  # Reader stand-in: anything responding to #warnings can be summarized
  # -------------------------------------------------------------------------
  describe 'with a reader stand-in emitting routine warnings' do
    let(:reader_double) { instance_double(SmarterCSV::Reader, warnings: warning_records) }

    context 'when the same warning was merged into one record' do
      let(:warning_records) do
        [
          { type: :encoding, code: :utf8_missing_binary_mode, severity: :warn, message: 'merged', count: 3 },
        ]
      end

      it 'reports the real occurrence count' do
        expect(SmarterCSV::WarningReport.summarize(reader_double)).to eq(utf8_missing_binary_mode: 3)
      end
    end

    context 'when the same warning was recorded once per occurrence (no merging)' do
      let(:warning_records) do
        [
          { type: :config, code: :chunk_size_default, severity: :warn, message: 'first', count: 1 },
          { type: :config, code: :chunk_size_default, severity: :warn, message: 'second', count: 1 },
        ]
      end

      it 'sums occurrences across records, so merging never changes the statistics' do
        expect(SmarterCSV::WarningReport.summarize(reader_double)).to eq(chunk_size_default: 2)
      end
    end

    context 'when records carry customer data and internal-only codes' do
      let(:warning_records) do
        [
          { type: :encoding, code: :utf8_missing_binary_mode, severity: :warn, message: 'row 7: Alice, alice@example.com', count: 2 },
          { type: :deprecation, code: :header_a_method, severity: :warn, message: 'internal API notice', count: 1 },
          { type: :internal, code: :some_future_internal_code, severity: :warn, message: 'not public', count: 5 },
        ]
      end

      it 'exposes only allowlisted codes and counts' do
        summary = SmarterCSV::WarningReport.summarize(reader_double)
        expect(summary).to eq(utf8_missing_binary_mode: 2)
      end

      it 'never leaks messages, field values, or whole warning records' do
        summary = SmarterCSV::WarningReport.summarize(reader_double)
        expect(summary.keys).to all(be_a(Symbol))
        expect(summary.values).to all(be_a(Integer))
        expect(summary.inspect).not_to include('Alice', 'alice@example.com', 'internal')
      end
    end
  end

  # -------------------------------------------------------------------------
  # Full-table vs chunked reads of the same file
  # -------------------------------------------------------------------------
  describe 'chunk-size invariance' do
    it 'reports identical categories and counts for full-table and any chunk size' do
      expected = { utf8_missing_binary_mode: 1 }

      expect(SmarterCSV::WarningReport.summarize(import(file_one))).to eq(expected)

      [1, 2, 3, 100].each do |size|
        expect(SmarterCSV::WarningReport.summarize(import(file_one, chunk_size: size))).to eq(expected)
      end
    end

    it 'reports identical categories and counts for each_chunk with any chunk size' do
      expected = { utf8_missing_binary_mode: 1 }

      [1, 2, 3, 100].each do |size|
        reader = SmarterCSV::Reader.new(StringIO.new(file_one), chunk_size: size)
        reader.each_chunk { |_chunk, _i| }
        expect(SmarterCSV::WarningReport.summarize(reader)).to eq(expected)
      end
    end

    it 'keeps the full internal record available for authorized review' do
      reader = import(file_one, chunk_size: 2)
      internal = reader.warnings.find { |w| w[:code] == :utf8_missing_binary_mode }
      expect(internal[:count]).to eq(1)
      expect(internal[:severity]).to eq(:warn)
      expect(internal[:message]).to include('utf-8')
    end
  end

  # -------------------------------------------------------------------------
  # Reusing the same Reader across runs
  # -------------------------------------------------------------------------
  describe 'reusing the same Reader across runs' do
    # IO-like input whose in-memory content can be swapped between runs, so the
    # same Reader instance can be reused. Reader closes its handle after each
    # run; this double stays usable.
    let(:reusable_input_class) do
      Class.new do
        def initialize(content)
          @io = StringIO.new(content)
        end

        def reset(content)
          @io = StringIO.new(content)
        end

        def gets(*args) = @io.gets(*args)
        def read(*args) = @io.read(*args)
        def rewind = @io.rewind
        def pos = @io.pos
        def eof? = @io.eof?
        def external_encoding = @io.external_encoding
        def close = nil
      end
    end

    it 'does not carry warnings from the previous run into the next' do
      input = reusable_input_class.new(file_one)
      reader = SmarterCSV::Reader.new(input)

      reader.process # run 1 over file_one warns
      expect(SmarterCSV::WarningReport.summarize(reader)).to eq(utf8_missing_binary_mode: 1)

      input.reset(file_two) # run 2 over the clean file
      reader.process
      expect(SmarterCSV::WarningReport.summarize(reader)).to eq({})
      expect(reader.warnings).to eq([]) # internal diagnostics are per-run, too
    end

    it 'counts each run separately instead of accumulating occurrences' do
      input = reusable_input_class.new(file_one)
      reader = SmarterCSV::Reader.new(input)

      reader.process
      input.reset(file_one)
      reader.process

      # the second run reports its own single occurrence, not 2
      expect(SmarterCSV::WarningReport.summarize(reader)).to eq(utf8_missing_binary_mode: 1)
      internal = reader.warnings.find { |w| w[:code] == :utf8_missing_binary_mode }
      expect(internal[:count]).to eq(1)
    end

    it 'applies the per-run reset to chunked reads as well' do
      input = reusable_input_class.new(file_one)
      reader = SmarterCSV::Reader.new(input, chunk_size: 2)

      reader.process
      input.reset(file_one)
      reader.process

      expect(SmarterCSV::WarningReport.summarize(reader)).to eq(utf8_missing_binary_mode: 1)
    end

    it 're-warns per each_chunk run instead of incrementing the previous run' do
      input = reusable_input_class.new(file_two)
      reader = SmarterCSV::Reader.new(input)

      reader.each_chunk { |_chunk, _i| }
      input.reset(file_two)
      reader.each_chunk { |_chunk, _i| }

      expect(SmarterCSV::WarningReport.summarize(reader)).to eq(chunk_size_default: 1)
    end
  end

  # -------------------------------------------------------------------------
  # Class-level entry points
  # -------------------------------------------------------------------------
  describe 'class-level integration' do
    it 'summarizes SmarterCSV.warnings after a class-level call' do
      SmarterCSV.parse(file_one)
      expect(SmarterCSV::WarningReport.summarize(SmarterCSV)).to eq(utf8_missing_binary_mode: 1)
    end

    it 'reports nothing after a clean class-level call' do
      SmarterCSV.parse(file_two)
      expect(SmarterCSV::WarningReport.summarize(SmarterCSV)).to eq({})
    end
  end
end
