# frozen_string_literal: true
require 'json'

require 'spec_helper'

RSpec.describe DriverSwitch::Coverage do
  let(:coverage) { described_class.new }

  def batch(dir:, driver:, watermark:, complete: true)
    DriverSwitch::Batch.new(
      dir: dir, driver: driver, at: watermark, watermark: watermark,
      observed_files: 1, planned_files: 1, complete: complete,
      reason: 'spec', degraded: !complete, events: []
    )
  end

  it 'only lets a complete poll batch cover a native batch' do
    coverage.record_switch('svc-a', at: 5)
    coverage.record_batch(batch(dir: 'svc-a', driver: 'native:stub-stream/v1', watermark: 4))
    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 4, complete: false))
    expect(coverage.covered?('svc-a')).to be(false)

    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 6))
    expect(coverage.covered?('svc-a')).to be(true)
  end

  it 'extends the blind window across an open and later closed gap' do
    coverage.record_switch('svc-a', at: 5)
    coverage.record_batch(batch(dir: 'svc-a', driver: 'native:stub-stream/v1', watermark: 4))
    coverage.record_gap('svc-a', opened_at: 8)
    expect(coverage.blind_window_closed?('svc-a')).to be(false)

    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 6))
    expect(coverage.blind_window_closed?('svc-a')).to be(false)

    coverage.close_gap('svc-a', closed_at: 11)
    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 11))
    expect(coverage.blind_window_closed?('svc-a')).to be(true)
  end

  it 'vetoes coverage while a gap is open even if a watermark was reached' do
    coverage.record_switch('svc-a', at: 5)
    coverage.record_batch(batch(dir: 'svc-a', driver: 'native:stub-stream/v1', watermark: 4))
    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 6))
    expect(coverage.covered?('svc-a')).to be(true)

    coverage.record_gap('svc-a', opened_at: 8)
    expect(coverage.covered?('svc-a')).to be(false)

    coverage.close_gap('svc-a', closed_at: 11)
    coverage.record_batch(batch(dir: 'svc-a', driver: 'polling:stub-rescan/v1', watermark: 11))
    expect(coverage.covered?('svc-a')).to be(true)
  end

  it 'survives a snapshot round-trip with string or symbol keys' do
    coverage.record_switch('svc-a', at: 5)
    restored = described_class.new.restore(JSON.parse(JSON.generate(coverage.snapshot), symbolize_names: false))
    expect(restored.blind_window('svc-a')).to eq([5, 5])
  end
end
