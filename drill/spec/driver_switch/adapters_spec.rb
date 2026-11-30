# frozen_string_literal: true

require 'spec_helper'

RSpec.describe DriverSwitch::Adapters::Native do
  let(:clock) { DriverSwitch::Clock.new(start: 4) }
  let(:source) { DriverSwitch::Scenario.build }
  let(:native) { described_class.new(name: 'native', source: source, clock: clock) }

  it 'carries a stable native driver identity on every batch' do
    expect(native.driver).to eq('native:stub-stream/v1')
    expect(native.poll('svc-a').driver).to eq('native:stub-stream/v1')
  end

  it 'freezes its cursor once stopped and returns nil (blind window)' do
    native.poll('svc-a')
    native.stop
    clock.advance(6)
    expect(native.poll('svc-a')).to be_nil
  end
end

RSpec.describe DriverSwitch::Adapters::Polling do
  let(:clock) { DriverSwitch::Clock.new(start: 6) }
  let(:source) { DriverSwitch::Scenario.build }
  let(:polling) { described_class.new(name: 'polling', source: source, clock: clock) }

  it 'identifies as the polling driver and produces a complete sweep' do
    batch = polling.sweep('svc-b')
    expect(batch.driver).to eq('polling:stub-rescan/v1')
    expect(batch).to be_complete
  end

  it 'keeps a gap marker on failure while another directory stays readable' do
    clock.advance(2) # t=8, inside the svc-a fault window
    degraded = polling.sweep('svc-a')
    healthy = polling.sweep('svc-b')

    expect(degraded).to be_degraded
    expect(degraded).not_to be_complete
    expect(polling.open_gaps.keys).to eq(['svc-a'])
    expect(healthy).to be_complete
  end

  it 'closes the gap after a successful backfill and keeps it closed' do
    clock.advance(2)
    polling.sweep('svc-a')
    source.clear_fault('svc-a')
    clock.advance(3) # t=11
    first = polling.close_gap('svc-a', at: clock.now)
    second = polling.close_gap('svc-a', at: clock.now)
    expect(first.closed_at).to eq(11)
    expect(second.closed_at).to eq(11)
    expect(polling.open_gaps).to be_empty
  end
end
