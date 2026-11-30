# frozen_string_literal: true

RSpec.describe Listen::QueueOptimizer do
  let(:config) { instance_double(Listen::QueueOptimizer::Config) }
  subject { described_class.new(config) }

  # watched dir
  let(:dir) { fake_path('dir') }

  # files
  let(:foo) { fake_path('foo') }
  let(:bar) { fake_path('bar') }
  let(:ignored) { fake_path('ignored') }

  before do
    allow(config).to receive(:debug)

    allow(dir).to receive(:+).with('foo') { foo }
    allow(dir).to receive(:+).with('bar') { bar }
    allow(dir).to receive(:+).with('ignored') { ignored }

    allow(config).to receive(:silenced?).
      with(Pathname('ignored'), :file) { true }

    allow(config).to receive(:silenced?).
      with(Pathname('foo'), :file) { false }

    allow(config).to receive(:silenced?).
      with(Pathname('bar'), :file) { false }

    allow(config).to receive(:exist?).with(foo).and_return(true)
    allow(config).to receive(:exist?).with(bar).and_return(true)
    allow(config).to receive(:exist?).with(ignored).and_return(true)
  end

  describe 'smoosh_changes' do
    subject { described_class.new(config).smoosh_changes(changes) }

    context 'with rename from temp file' do
      let(:changes) do
        [
          [:file, :modified, dir, 'foo'],
          [:file, :removed, dir, 'foo'],
          [:file, :added, dir, 'foo'],
          [:file, :modified, dir, 'foo']
        ]
      end
      it { is_expected.to eq(modified: ['foo'], added: [], removed: []) }
    end

    context 'with a detected temp file' do
      before { allow(config).to receive(:exist?).with(foo).and_return(false) }

      let(:changes) do
        [
          [:file, :added, dir, 'foo'],
          [:file, :modified, dir, 'foo'],
          [:file, :removed, dir, 'foo'],
          [:file, :modified, dir, 'foo']
        ]
      end
      it { is_expected.to eq(modified: [], added: [], removed: []) }
    end

    # e.g. "mv foo x && mv x foo" is like "touch foo"
    context 'when double move' do
      let(:changes) do
        [
          [:file, :removed, dir, 'foo'],
          [:file, :added, dir, 'foo']
        ]
      end
      it { is_expected.to eq(modified: ['foo'], added: [], removed: []) }
    end

    context 'with cookie' do
      context 'when single moved' do
        let(:changes) { [[:file, :moved_to, dir, 'foo', { cookie: 4321 }]] }
        it { is_expected.to eq(modified: [], added: ['foo'], removed: []) }
      end

      context 'when related moved_to' do
        let(:changes) do
          [
            [:file, :moved_from, dir, 'foo', { cookie: 4321 }],
            [:file, :moved_to, dir, 'bar', { cookie: 4321 }]
          ]
        end
        it { is_expected.to eq(modified: [], added: ['bar'], removed: []) }
      end

      # Scenario with workaround for editors using rename()
      context 'when related moved_to with ignored moved_from' do
        let(:changes) do
          [
            [:file, :moved_from, dir, 'ignored', { cookie: 4321 }],
            [:file, :moved_to, dir, 'foo', { cookie: 4321 }]
          ]
        end
        it { is_expected.to eq(modified: ['foo'], added: [], removed: []) }
      end
    end

    context 'with no cookie' do
      context 'with ignored file' do
        let(:changes) { [[:file, :modified, dir, 'ignored']] }
        it { is_expected.to eq(modified: [], added: [], removed: []) }
      end
    end
  end

  describe 'smoosh_changes_with_audit' do
    let(:audit) { Listen::Audit.new(adapter: 'Listen::Adapter::Polling', root: 'dir') }

    def smoosh
      described_class.new(config).smoosh_changes_with_audit(changes, audit)
    end

    context 'with a paired editor save (silenced moved_from + moved_to)' do
      let(:changes) do
        [
          [:file, :moved_from, dir, 'ignored', { cookie: 1 }],
          [:file, :moved_to, dir, 'foo', { cookie: 1 }]
        ]
      end

      it 'keeps the familiar final modified state' do
        hash, = smoosh
        expect(hash).to eq(modified: ['foo'], added: [], removed: [])
      end

      it 'records the full pairing as existence based evidence' do
        _, result = smoosh
        fact = result.for_change(:modified).first

        expect(fact.path).to eq('foo')
        expect(fact.rule).to eq(:editor_rename)
        expect(fact).to be_existence_based
        expect(fact.adapter).to eq('Listen::Adapter::Polling')
        expect(fact.root).to eq('dir')
        expect(fact.events.map { |event| event[:change] }).
          to eq(%i[moved_from moved_to])
        expect(fact.events.map { |event| event[:sequence] }).to eq([0, 1])
        expect(fact.events.first[:silenced]).to eq(true)
        expect(fact.events.last[:silenced]).to eq(false)
      end
    end

    context 'with a plain remove then add of the same file' do
      let(:changes) do
        [
          [:file, :removed, dir, 'foo'],
          [:file, :added, dir, 'foo']
        ]
      end

      it 'keeps the familiar final modified state' do
        hash, = smoosh
        expect(hash).to eq(modified: ['foo'], added: [], removed: [])
      end

      it 'records a distinct add/remove pair fact' do
        _, result = smoosh
        fact = result.for_change(:modified).first

        expect(fact.rule).to eq(:add_remove_pair)
        expect(fact).to be_existence_based
        expect(fact.events.map { |event| event[:change] }).
          to eq(%i[removed added])
      end
    end

    it 'produces different facts for the same final modified state' do
      editor = [
        [:file, :moved_from, dir, 'ignored', { cookie: 7 }],
        [:file, :moved_to, dir, 'foo', { cookie: 7 }]
      ]
      pair = [
        [:file, :removed, dir, 'foo'],
        [:file, :added, dir, 'foo']
      ]

      editor_hash, editor_audit =
        described_class.new(config).smoosh_changes_with_audit(editor, Listen::Audit.new)
      pair_hash, pair_audit =
        described_class.new(config).smoosh_changes_with_audit(pair, Listen::Audit.new)

      expect(editor_hash).to eq(pair_hash)
      expect(editor_audit.facts).not_to eq(pair_audit.facts)
      expect(editor_audit.facts.first.rule).to eq(:editor_rename)
      expect(pair_audit.facts.first.rule).to eq(:add_remove_pair)
    end

    context 'with an unambiguous event sequence' do
      let(:changes) { [[:file, :modified, dir, 'bar']] }

      it 'marks the conclusion as proven by the events, not existence' do
        _, result = smoosh
        fact = result.for_change(:modified).first

        expect(fact.basis).to eq(:event_sequence)
        expect(fact).not_to be_existence_based
        expect(fact.rule).to be_nil
      end
    end

    context 'with a remove that leaves no file' do
      before { allow(config).to receive(:exist?).with(bar).and_return(false) }

      let(:changes) { [[:file, :removed, dir, 'bar']] }

      it 'binds the removal to the remove event' do
        hash, result = smoosh
        expect(hash).to eq(modified: [], added: [], removed: ['bar'])
        fact = result.for_change(:removed).first
        expect(fact.basis).to eq(:event_sequence)
        expect(fact.events.map { |event| event[:change] }).to eq([:removed])
      end
    end
  end
end
