# frozen_string_literal: true

RSpec.describe Listen::Audit do
  describe Listen::Audit::Fact do
    subject do
      described_class.new(
        change: :modified,
        path: 'foo',
        adapter: 'Listen::Adapter::Polling',
        root: '/watch',
        events: [{ sequence: 0, change: :removed }],
        basis: :existence,
        rule: :add_remove_pair
      )
    end

    it 'exposes the bound evidence' do
      expect(subject.change).to eq(:modified)
      expect(subject.path).to eq('foo')
      expect(subject.adapter).to eq('Listen::Adapter::Polling')
      expect(subject.root).to eq('/watch')
      expect(subject.rule).to eq(:add_remove_pair)
      expect(subject.events).to eq([{ sequence: 0, change: :removed }])
    end

    it 'flags existence based conclusions' do
      expect(subject).to be_existence_based
    end

    it 'does not flag event sequence conclusions' do
      fact = described_class.new(change: :added, path: 'bar',
                                 basis: :event_sequence)
      expect(fact).not_to be_existence_based
    end

    it 'serializes to a hash including the flag' do
      expect(subject.to_h).to include(
        change: :modified,
        path: 'foo',
        basis: :existence,
        existence_based: true
      )
    end

    it 'compares facts by content' do
      other = described_class.new(
        change: :modified, path: 'foo',
        adapter: 'Listen::Adapter::Polling', root: '/watch',
        events: [{ sequence: 0, change: :removed }],
        basis: :existence, rule: :add_remove_pair
      )
      expect(subject).to eq(other)
    end
  end

  describe '#record' do
    subject { described_class.new(adapter: 'Listen::Adapter::Darwin', root: '/root') }

    it 'binds the adapter and root onto every fact' do
      fact = subject.record(change: :modified, path: 'a', events: [])
      expect(fact.adapter).to eq('Listen::Adapter::Darwin')
      expect(fact.root).to eq('/root')
      expect(subject.facts).to contain_exactly(fact)
    end

    it 'filters facts by final change' do
      subject.record(change: :modified, path: 'a', events: [])
      subject.record(change: :added, path: 'b', events: [])
      expect(subject.for_change(:modified).map(&:path)).to eq(['a'])
    end

    it 'lists only existence based facts' do
      subject.record(change: :added, path: 'b', events: [],
                     basis: :event_sequence)
      subject.record(change: :modified, path: 'a', events: [],
                     basis: :existence)
      expect(subject.existence_based.map(&:path)).to eq(['a'])
    end
  end
end
