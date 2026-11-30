# frozen_string_literal: true

require 'listen/event/flush'
require 'listen/event/queue'
require 'listen/monotonic_time'

RSpec.describe Listen::Event::Flush do
  it 'is not done until acknowledged' do
    flush = described_class.new(0.05)

    expect(flush.wait).to be(false)
    flush.acknowledge
    expect(flush.wait).to be(true)
  end

  it 'wakes a waiter when acknowledged' do
    flush = described_class.new(1.0)
    waiter = Thread.new { flush.wait }

    sleep 0.05
    flush.acknowledge

    expect(waiter.value).to be(true)
  end

  describe 'queue integration' do
    let(:config) { instance_double(Listen::Event::Queue::Config, relative?: false) }
    subject { Listen::Event::Queue.new(config) }

    it 'places the barrier behind already queued events' do
      subject << [:file, :modified, Pathname('/dir'), 'a.conf', {}]
      barrier = nil

      t = Thread.new { subject.flush(timeout: 1.0) }
      # Give flush a moment to enqueue its barrier before popping.
      sleep 0.05
      first = subject.pop
      barrier = subject.pop
      expect(barrier).to be_a(described_class)

      barrier.acknowledge
      expect(t.value).to be(true)
      expect(first.first).to eq(:file)
    end

    it 'times out when nobody acknowledges the barrier' do
      expect(subject.flush(timeout: 0.05)).to be(false)
      expect(subject.pop).to be_a(described_class)
    end
  end
end
