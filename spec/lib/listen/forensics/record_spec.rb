# frozen_string_literal: true

require 'listen/forensics/record'
require 'listen/forensics/errors'

RSpec.describe Listen::Forensics::Record do
  subject(:record) { described_class.new('batch-1', 3) }

  it 'starts empty and partial' do
    expect(record.written).to eq(0)
    expect(record.total).to eq(3)
    expect(record.pending).to eq(3)
    expect(record.state).to eq(:partial)
    expect(record).to_not be_complete
    expect(record).to_not be_acknowledged
  end

  it 'tracks progress toward completion' do
    record.advance(2)
    expect(record.written).to eq(2)
    expect(record.pending).to eq(1)
    expect(record.state).to eq(:partial)

    record.advance
    expect(record).to be_complete
    expect(record.state).to eq(:complete)
  end

  it 'records a failure without losing written progress' do
    record.advance
    error = Listen::Forensics::ArchiveError.new('boom', 'batch-1', 1, 3)
    record.fail(error)

    expect(record.state).to eq(:failed)
    expect(record.written).to eq(1)
    expect(record.error).to eq(error)
  end

  it 'moves to acknowledged only after completion' do
    record.advance(3)
    record.acknowledge
    expect(record.state).to eq(:acknowledged)
    expect(record).to be_acknowledged
  end

  it 'recovers from a failure while keeping written progress' do
    record.advance
    record.fail(Listen::Forensics::ArchiveError.new('boom', 'batch-1', 1, 3))
    expect(record.state).to eq(:failed)

    record.recover
    expect(record.state).to eq(:partial)
    expect(record.written).to eq(1)
    expect(record.error).to be_nil
  end

  it 'never reports more written than total' do
    record.advance(99)
    expect(record.written).to eq(3)
  end
end
