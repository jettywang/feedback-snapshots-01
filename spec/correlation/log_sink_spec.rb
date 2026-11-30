# frozen_string_literal: true

require 'stringio'
require 'logger'
require 'json'
require 'lograge/correlation/log_sink'

describe Lograge::Correlation::LogSink do
  let(:log_output) { StringIO.new }
  let(:logger) do
    Logger.new(log_output).tap { |log| log.formatter = ->(_, _, _, msg) { "#{msg}\n" } }
  end

  let(:record) do
    {
      correlation_id: 'cid-123',
      confirmed: true,
      sequence: 2,
      category: 'sql',
      source: 'active_record'
    }
  end

  it 'emits the evidence record as a single JSON line' do
    described_class.new(logger: logger).call(record)

    parsed = JSON.parse(log_output.string.strip)
    expect(parsed).to eq(
      'correlation_id' => 'cid-123',
      'confirmed' => true,
      'sequence' => 2,
      'category' => 'sql',
      'source' => 'active_record'
    )
  end

  it 'falls back to Lograge.logger when none is provided' do
    Lograge.logger = logger
    described_class.new.call(record)

    expect(JSON.parse(log_output.string.strip)).to include('category' => 'sql')
  end
end
