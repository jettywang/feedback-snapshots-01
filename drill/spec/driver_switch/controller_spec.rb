# frozen_string_literal: true

require 'spec_helper'

RSpec.describe DriverSwitch::Controller do
  let(:dir) { Dir.mktmpdir }
  let(:ledger_path) { File.join(dir, 'ledger.jsonl') }

  def fresh_controller
    described_class.new(ledger_path: ledger_path)
  end

  def run_to_degraded(controller)
    DriverSwitch::Scenario::DIRECTORIES.each { |watched| controller.native_observe(watched) }
    controller.switch_to_polling
    controller.clock.advance(6 - controller.clock.now)
    DriverSwitch::Scenario::DIRECTORIES.each { |watched| controller.polling_sweep(watched) }
    controller.clock.advance(8 - controller.clock.now)
    controller.polling_sweep('svc-a') # faulted -> gap
    controller.polling_sweep('svc-b')
    controller
  end

  it 'moves through the FSM and parks degraded on a failed rebuild' do
    controller = run_to_degraded(fresh_controller)
    expect(controller.state).to eq(:polling_degraded)
    expect(controller.polling.open_gaps.keys).to eq(['svc-a'])
  end

  it 'blocks restoring dependency while any gate fails' do
    controller = run_to_degraded(fresh_controller)
    expect { controller.restore_native }.to raise_error(DriverSwitch::Controller::NotReady)
  end

  it 'becomes ready and restorable only after backfill closes the gap' do
    controller = run_to_degraded(fresh_controller)
    controller.clock.advance(10 - controller.clock.now)
    controller.clear_fault('svc-a')
    [11, 12].each do |tick|
      controller.clock.advance(tick - controller.clock.now)
      DriverSwitch::Scenario::DIRECTORIES.each { |watched| controller.backfill(watched) }
    end

    expect(controller.ready?).to be(true)
    expect { controller.restore_native }.not_to raise_error
    expect(controller.state).to eq(:native_restored)
  end

  it 'resumes identical readiness across a snapshot/ledger round-trip' do
    controller = run_to_degraded(fresh_controller)
    snapshot = controller.snapshot

    resumed = fresh_controller.restore_snapshot(snapshot)
    expect(resumed.state).to eq(:polling_degraded)
    expect(resumed.readiness['svc-a'][:open_gap]).to be(true)
    expect(resumed.readiness['svc-b'][:scan_integrity]).to eq(:complete)
  end

  it 'rejects illegal FSM transitions' do
    controller = fresh_controller
    expect { controller.backfill('svc-a') }
      .to raise_error(DriverSwitch::Controller::IllegalTransition)
  end
end
