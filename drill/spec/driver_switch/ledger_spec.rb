# frozen_string_literal: true

require 'spec_helper'

RSpec.describe DriverSwitch::Ledger do
  let(:path) { File.join(Dir.mktmpdir, 'ledger.jsonl') }
  let(:ledger) { described_class.new(path) }

  it 'chains records and verifies an untouched ledger' do
    3.times { |index| ledger.append(at: index, kind: 'batch', dir: 'a', n: index) }
    expect(ledger.verify).to include(ok: true, records: 3)
  end

  it 'detects a rewritten middle record' do
    3.times { |index| ledger.append(at: index, kind: 'batch', dir: 'a', n: index) }
    lines = File.readlines(path)
    lines[1].sub!(/"n":1/, '"n":99')
    File.write(path, lines.join)

    expect(described_class.new(path).verify[:ok]).to be(false)
  end

  it 'keeps every old batch readable (append-only)' do
    ledger.append(at: 1, kind: 'batch', dir: 'a', watermark: 1)
    ledger.append(at: 2, kind: 'batch', dir: 'a', watermark: 2)
    expect(ledger.all('batch').size).to eq(2)
    expect(ledger.all('batch').first[:data][:watermark]).to eq(1)
  end
end
