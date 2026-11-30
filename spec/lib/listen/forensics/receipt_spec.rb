# frozen_string_literal: true

require 'listen/forensics/receipt'

RSpec.describe Listen::Forensics::Receipt do
  it 'reports a partial delivery' do
    receipt = described_class.new('batch-1', written: 2, total: 4, archived: false)
    expect(receipt).to_not be_complete
    expect(receipt.pending).to eq(2)
    expect(receipt.archived).to eq(false)
  end

  it 'reports a finished delivery' do
    receipt = described_class.new('batch-1', written: 4, total: 4, archived: true)
    expect(receipt).to be_complete
    expect(receipt.pending).to eq(0)
  end
end
