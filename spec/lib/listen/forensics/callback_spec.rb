# frozen_string_literal: true

require 'listen/forensics/callback'
require 'listen/forensics/memory_archiver'
require 'listen/forensics/errors'

RSpec.describe Listen::Forensics::Callback do
  let(:archiver) { Listen::Forensics::MemoryArchiver.new }

  describe 'failure then redelivery under a stable batch id' do
    subject(:callback) { described_class.new(archiver) }

    let(:changes) { { modified: ['one.rb', 'two.rb', 'three.rb'] } }

    it 'reports partial progress, then completes on redelivery with the same id' do
      archiver.fail_once(after: 1)

      first_receipt = callback.call(changes[:modified])
      batch_id = first_receipt.batch_id

      expect(first_receipt).to_not be_complete
      expect(first_receipt.written).to eq(1)
      expect(first_receipt.total).to eq(3)
      expect(archiver.state(batch_id)).to eq(:failed)
      expect(archiver.storage).to eq(['one.rb'])

      archiver.stop_failing
      second_receipt = callback.redeliver(batch_id, **changes)

      expect(second_receipt.batch_id).to eq(batch_id)
      expect(second_receipt).to be_complete
      expect(second_receipt.written).to eq(3)
      expect(archiver.state(batch_id)).to eq(:complete)
      expect(archiver.storage).to eq(['one.rb', 'two.rb', 'three.rb'])
    end

    it 'lets the caller acknowledge only the fully handled batch' do
      archiver.fail_once(after: 1)
      receipt = callback.call(changes[:modified])

      expect { callback.acknowledge(receipt.batch_id) }.
        to raise_error(Listen::Forensics::IncompleteBatch)

      archiver.stop_failing
      callback.redeliver(receipt.batch_id, **changes)
      callback.acknowledge(receipt.batch_id)

      expect(archiver.state(receipt.batch_id)).to eq(:acknowledged)
    end

    it 'keeps a later delivery in its own batch instead of the previous one' do
      archiver.fail_once(after: 1)
      first = callback.call(['one.rb', 'two.rb'])
      archiver.stop_failing

      second = callback.call(['three.rb'])

      expect(second.batch_id).to_not eq(first.batch_id)
      expect(archiver.records.keys).to contain_exactly(first.batch_id, second.batch_id)
      expect(archiver.record(first.batch_id).written).to eq(1)
      expect(archiver.record(second.batch_id)).to be_complete
      expect(archiver.storage).to eq(['one.rb', 'three.rb'])
    end

    it 'rejects a redelivery whose contents no longer match its id' do
      receipt = callback.call(['one.rb'])

      expect { callback.redeliver(receipt.batch_id, modified: ['one.rb', 'two.rb']) }.
        to raise_error(Listen::Forensics::BatchMismatch)
    end
  end

  describe 'traditional callback completion' do
    it 'works as a plain (modified, added, removed) block and generates unique ids' do
      completed = []
      archiver = Listen::Forensics::MemoryArchiver.new
      traditional = described_class.new(archiver)

      block = traditional.to_proc
      receipt = block.call(['edited.rb'], ['new.rb'], ['gone.rb'])

      expect(receipt).to be_complete
      expect(receipt.batch_id).to start_with('batch-')
      expect(archiver.storage).to eq(['edited.rb', 'new.rb', 'gone.rb'])
      completed << receipt.batch_id

      another = block.call(['other.rb'], [], [])
      completed << another.batch_id

      expect(completed.uniq.size).to eq(2)
      expect(archiver.record(receipt.batch_id).state).to eq(:complete)
    end

    it 'accepts a custom id generator so identities can be externally controlled' do
      ids = %w[fixed-1 fixed-1].each
      callback = described_class.new(archiver, id_generator: -> { ids.next })

      first = callback.call(['one.rb'])
      redelivery = callback.call(['one.rb'])

      expect(redelivery.batch_id).to eq(first.batch_id)
      expect(archiver.storage).to eq(['one.rb'])
    end
  end
end
