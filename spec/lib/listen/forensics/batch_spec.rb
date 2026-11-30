# frozen_string_literal: true

require 'listen/forensics/batch'

RSpec.describe Listen::Forensics::Batch do
  subject(:batch) do
    described_class.new('batch-1', modified: ['a.rb'], added: ['b.rb'], removed: ['c.rb'])
  end

  it 'exposes its stable identity and grouped changes' do
    expect(batch.id).to eq('batch-1')
    expect(batch.modified).to eq(['a.rb'])
    expect(batch.added).to eq(['b.rb'])
    expect(batch.removed).to eq(['c.rb'])
  end

  it 'flattens the groups into ordered entries' do
    expect(batch.entries).to eq(['a.rb', 'b.rb', 'c.rb'])
    expect(batch.size).to eq(3)
  end

  it 'is immutable' do
    expect(batch).to be_frozen
    expect { batch.modified << 'x.rb' }.to raise_error(FrozenError)
  end

  it 'compares by identity and contents' do
    same = described_class.new('batch-1', modified: ['a.rb'], added: ['b.rb'], removed: ['c.rb'])
    other = described_class.new('batch-2', modified: ['a.rb'], added: ['b.rb'], removed: ['c.rb'])

    expect(batch).to eq(same)
    expect(batch).to_not eq(other)
  end
end
