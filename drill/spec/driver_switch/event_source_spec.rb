# frozen_string_literal: true

require 'spec_helper'

RSpec.describe DriverSwitch::EventSource do
  let(:events) do
    [
      { time: 1, dir: 'a', type: :added, rel: 'f1' },
      { time: 3, dir: 'a', type: :modified, rel: 'f1' },
      { time: 2, dir: 'b', type: :added, rel: 'g1' }
    ]
  end
  let(:inventory) { { 'a' => 1, 'b' => 1 } }
  let(:source) { described_class.new(events, inventory) }

  it 'returns events ordered and bounded by the deadline' do
    expect(source.events_up_to(2).map { |event| event[:time] }).to eq([1, 2])
  end

  it 'counts distinct paths expected at a given time, not the final tree' do
    expect(source.expected_files_at('a', 1)).to eq(1)
    expect(source.scan_at('a', 3).last).to eq(1)
  end

  it 'raises a ScanFault only for the faulted directory' do
    source.inject_fault('a', from: 2, to: 4)
    expect { source.scan_at('a', 3) }.to raise_error(DriverSwitch::ScanFault)
    expect { source.scan_at('b', 3) }.not_to raise_error
  end

  it 'becomes readable again after the fault is cleared' do
    source.inject_fault('a', from: 2, to: 4)
    source.clear_fault('a')
    expect { source.scan_at('a', 3) }.not_to raise_error
  end
end
