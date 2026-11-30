# frozen_string_literal: true

require 'listen/forensics/memory_archiver'
require 'listen/forensics/batch'
require 'listen/forensics/errors'

RSpec.describe Listen::Forensics::MemoryArchiver do
  subject(:archiver) { described_class.new }

  let(:files) { ['one.rb', 'two.rb', 'three.rb', 'four.rb'] }
  let(:batch) { Listen::Forensics::Batch.new('batch-1', modified: files) }

  describe 'a write that fails halfway' do
    before { archiver.fail_once(after: 2) }

    it 'keeps the entries written before the failure and marks the batch failed' do
      expect { archiver.archive(batch) }.
        to raise_error(Listen::Forensics::ArchiveError) do |error|
          expect(error.batch_id).to eq('batch-1')
          expect(error.written).to eq(2)
          expect(error.total).to eq(4)
        end

      expect(archiver.storage).to eq(['one.rb', 'two.rb'])
      expect(archiver.written?('one.rb')).to eq(true)
      expect(archiver.written?('three.rb')).to eq(false)

      record = archiver.record('batch-1')
      expect(record.written).to eq(2)
      expect(record.total).to eq(4)
      expect(record.pending).to eq(2)
      expect(record.state).to eq(:failed)
    end

    it 'resumes from the first unwritten entry on redelivery with the same id' do
      expect { archiver.archive(batch) }.to raise_error(Listen::Forensics::ArchiveError)

      archiver.stop_failing
      record = archiver.archive(batch)

      expect(archiver.storage).to eq(files)
      expect(record).to be_complete
      expect(record.state).to eq(:complete)
      expect(record.written).to eq(4)
      # already written entries were not duplicated
      expect(archiver.storage.size).to eq(4)
    end
  end

  describe 'successful archive' do
    it 'writes every entry and exposes a complete record' do
      record = archiver.archive(batch)

      expect(archiver.storage).to eq(files)
      expect(record).to be_complete
      expect(archiver.state('batch-1')).to eq(:complete)
    end
  end

  describe 'idempotent redelivery' do
    it 'does not duplicate entries when a completed batch is redelivered' do
      archiver.archive(batch)
      archiver.archive(batch)

      expect(archiver.storage).to eq(files)
      expect(archiver.record('batch-1').written).to eq(4)
    end
  end

  describe 'batch isolation' do
    it 'keeps a separate record per batch id and never merges them' do
      first = Listen::Forensics::Batch.new('batch-1', modified: ['one.rb', 'two.rb'])
      second = Listen::Forensics::Batch.new('batch-2', added: ['three.rb'])

      archiver.fail_once(after: 1)
      expect { archiver.archive(first) }.to raise_error(Listen::Forensics::ArchiveError)
      archiver.stop_failing

      archiver.archive(second)

      expect(archiver.record('batch-1').state).to eq(:failed)
      expect(archiver.record('batch-1').written).to eq(1)
      expect(archiver.record('batch-2').state).to eq(:complete)
      expect(archiver.record('batch-2').written).to eq(1)
      expect(archiver.records.keys).to eq(['batch-1', 'batch-2'])
      # the later batch is not booked against the unfinished previous one
      expect(archiver.storage).to eq(['one.rb', 'three.rb'])
    end

    it 'rejects a reused id carrying different changes' do
      archiver.archive(Listen::Forensics::Batch.new('batch-1', modified: ['one.rb']))
      conflicting = Listen::Forensics::Batch.new('batch-1', modified: ['one.rb', 'two.rb'])

      expect { archiver.archive(conflicting) }.
        to raise_error(Listen::Forensics::BatchMismatch) { |e| e.batch_id == 'batch-1' }
    end
  end

  describe '#acknowledge' do
    it 'acknowledges a complete batch' do
      archiver.archive(batch)
      archiver.acknowledge('batch-1')
      expect(archiver.state('batch-1')).to eq(:acknowledged)
    end

    it 'refuses to acknowledge an incomplete batch' do
      archiver.fail_once(after: 2)
      expect { archiver.archive(batch) }.to raise_error(Listen::Forensics::ArchiveError)

      expect { archiver.acknowledge('batch-1') }.
        to raise_error(Listen::Forensics::IncompleteBatch) do |error|
          expect(error.batch_id).to eq('batch-1')
          expect(error.written).to eq(2)
          expect(error.total).to eq(4)
        end
    end

    it 'leaves an acknowledged batch untouched on further redelivery' do
      archiver.archive(batch)
      archiver.acknowledge('batch-1')
      archiver.archive(batch)

      expect(archiver.storage).to eq(files)
      expect(archiver.state('batch-1')).to eq(:acknowledged)
    end
  end

  describe 'unknown batches' do
    it 'raises when a record is requested for an unseen id' do
      expect { archiver.record('nope') }.to raise_error(Listen::Forensics::Error, /unknown batch/)
      expect { archiver.acknowledge('nope') }.to raise_error(Listen::Forensics::Error, /unknown batch/)
    end
  end
end
