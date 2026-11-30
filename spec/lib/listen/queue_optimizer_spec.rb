# frozen_string_literal: true

RSpec.describe Listen::QueueOptimizer do
  let(:config) { instance_double(Listen::QueueOptimizer::Config) }
  subject { described_class.new(config) }

  # watched dir
  let(:dir) { fake_path('dir') }

  # canonical identity of the watched root (kept even when `dir` is rewritten
  # for relative display)
  let(:root) { fake_path('/real/root') }

  # a second watched root, used for cross-root isolation checks
  let(:other_dir) { fake_path('other_dir') }
  let(:other_root) { fake_path('/real/other_root') }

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
          [:file, :modified, dir, 'foo', nil, root],
          [:file, :removed, dir, 'foo', nil, root],
          [:file, :added, dir, 'foo', nil, root],
          [:file, :modified, dir, 'foo', nil, root]
        ]
      end
      it { is_expected.to eq(modified: [['foo', root]], added: [], removed: []) }
    end

    context 'with a detected temp file' do
      before { allow(config).to receive(:exist?).with(foo).and_return(false) }

      let(:changes) do
        [
          [:file, :added, dir, 'foo', nil, root],
          [:file, :modified, dir, 'foo', nil, root],
          [:file, :removed, dir, 'foo', nil, root],
          [:file, :modified, dir, 'foo', nil, root]
        ]
      end
      it { is_expected.to eq(modified: [], added: [], removed: []) }
    end

    # e.g. "mv foo x && mv x foo" is like "touch foo"
    context 'when double move' do
      let(:changes) do
        [
          [:file, :removed, dir, 'foo', nil, root],
          [:file, :added, dir, 'foo', nil, root]
        ]
      end
      it { is_expected.to eq(modified: [['foo', root]], added: [], removed: []) }
    end

    context 'with same-named files in two watched roots' do
      let(:other_foo) { fake_path('other_foo') }

      before do
        allow(other_dir).to receive(:+).with('settings.yml') { other_foo }
        allow(dir).to receive(:+).with('settings.yml') { foo }
        allow(config).to receive(:exist?).with(other_foo).and_return(true)
        allow(config).to receive(:silenced?).
          with(Pathname('settings.yml'), :file) { false }
      end

      let(:changes) do
        [
          [:file, :modified, dir, 'settings.yml', nil, root],
          [:file, :modified, other_dir, 'settings.yml', nil, other_root]
        ]
      end

      it 'keeps the changes tagged to their own roots without merging them' do
        expect(subject[:modified]).to contain_exactly(
          ['foo', root],
          ['other_foo', other_root]
        )
        expect(subject[:added]).to eq([])
        expect(subject[:removed]).to eq([])
      end

      it 'produces one entry per root (no cross-root squash)' do
        expect(subject[:modified].size).to eq(2)
      end
    end

    context 'with an event whose root is unknown' do
      let(:changes) do
        [[:file, :modified, dir, 'foo', nil, nil]]
      end

      it 'preserves the unknown (nil) root for later diagnosis' do
        expect(subject).to eq(modified: [['foo', nil]], added: [], removed: [])
      end
    end

    context 'with cookie' do
      context 'when single moved' do
        let(:changes) { [[:file, :moved_to, dir, 'foo', { cookie: 4321 }, root]] }
        it { is_expected.to eq(modified: [], added: [['foo', root]], removed: []) }
      end

      context 'when related moved_to' do
        let(:changes) do
          [
            [:file, :moved_from, dir, 'foo', { cookie: 4321 }, root],
            [:file, :moved_to, dir, 'bar', { cookie: 4321 }, root]
          ]
        end
        it { is_expected.to eq(modified: [], added: [['bar', root]], removed: []) }
      end

      # Scenario with workaround for editors using rename()
      context 'when related moved_to with ignored moved_from' do
        let(:changes) do
          [
            [:file, :moved_from, dir, 'ignored', { cookie: 4321 }, root],
            [:file, :moved_to, dir, 'foo', { cookie: 4321 }, root]
          ]
        end
        it { is_expected.to eq(modified: [['foo', root]], added: [], removed: []) }
      end
    end

    context 'with no cookie' do
      context 'with ignored file' do
        let(:changes) { [[:file, :modified, dir, 'ignored', nil, root]] }
        it { is_expected.to eq(modified: [], added: [], removed: []) }
      end
    end
  end
end
