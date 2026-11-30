# frozen_string_literal: true

require 'listen/event/config'

RSpec.describe Listen::Event::Config do
  let(:listener) { instance_double(Listen::Listener) }
  let(:event_queue) { instance_double(Listen::Event::Queue) }
  let(:queue_optimizer) { instance_double(Listen::QueueOptimizer) }
  let(:wait_for_delay) { 1.234 }

  context 'with a given block' do
    let(:myblock) { instance_double(Proc) }

    subject do
      described_class.new(
        listener,
        event_queue,
        queue_optimizer,
        wait_for_delay) do |*args|
          myblock.call(*args)
        end
    end

    it 'calls the block' do
      expect(myblock).to receive(:call).with(:foo, :bar)
      subject.call(:foo, :bar)
    end

    it 'is callable' do
      expect(subject).to be_callable
    end
  end

  describe 'audit block' do
    let(:audit_block) { proc { |*_args| } }

    subject do
      described_class.new(
        listener,
        event_queue,
        queue_optimizer,
        wait_for_delay,
        audit_block: audit_block,
        adapter_name: 'Listen::Adapter::Polling',
        root: '/watch'
      )
    end

    it 'is auditable and exposes the bound evidence source' do
      expect(subject).to be_auditable
      expect(subject.adapter_name).to eq('Listen::Adapter::Polling')
      expect(subject.root).to eq('/watch')
    end

    it 'invokes the audit block' do
      expect(audit_block).to receive(:call).with(:hash, :audit)
      subject.call_audit(:hash, :audit)
    end

    it 'delegates audited optimization to the queue optimizer' do
      audit = instance_double(Listen::Audit)
      expect(queue_optimizer).to receive(:smoosh_changes_with_audit).
        with(:changes, audit).and_return([:hash, audit])
      expect(subject.optimize_changes_with_audit(:changes, audit)).
        to eq([:hash, audit])
    end
  end

  context 'without an audit block' do
    subject do
      described_class.new(listener, event_queue, queue_optimizer,
                          wait_for_delay)
    end

    it 'is not auditable' do
      expect(subject).not_to be_auditable
    end

    it 'keeps the ordinary optimization path' do
      expect(queue_optimizer).to receive(:smoosh_changes).
        with(:changes).and_return(:hash)
      expect(subject.optimize_changes(:changes)).to eq(:hash)
    end
  end
end
