# frozen_string_literal: true

require 'logger'
require 'tmpdir'
require 'fileutils'

RSpec.describe Listen::Listener, 'root-scoped subscriptions' do
  let(:service_a) { Pathname.new(Dir.mktmpdir('listen-service-a-')) }
  let(:service_b) { Pathname.new(Dir.mktmpdir('listen-service-b-')) }

  let(:root_a) { service_a.realpath }
  let(:root_b) { service_b.realpath }

  let(:legacy_events) { [] }
  let(:events_a) { [] }
  let(:events_b) { [] }

  let(:legacy_block) do
    proc { |modified, added, removed| legacy_events << [modified, added, removed] }
  end

  subject(:listener) do
    described_class.new(service_a.to_s, service_b.to_s, &legacy_block)
  end

  after do
    FileUtils.rm_rf([service_a, service_b])
  end

  describe '#subscribe' do
    it 'returns the registered callback' do
      block = proc {}
      expect(listener.subscribe(service_a, &block)).to eq(block)
    end

    it 'accepts a path spelt differently from the realpath display name' do
      expect { listener.subscribe(service_a.join('.'), &proc {}) }.not_to raise_error
    end

    it 'rejects a directory that is not an approved watched root' do
      other = Pathname.new(Dir.mktmpdir('listen-other-'))
      begin
        expect { listener.subscribe(other, &proc {}) }.
          to raise_error(ArgumentError, /not an approved watched directory/)
      ensure
        FileUtils.rm_rf(other)
      end
    end

    it 'rejects a non-existing directory without touching the subscribers' do
      expect { listener.subscribe(service_a.join('nope'), &proc {}) }.
        to raise_error(ArgumentError, /does not exist/)
      expect(listener).not_to be_subscribers
    end

    it 'requires a block' do
      expect { listener.subscribe(service_a) }.
        to raise_error(ArgumentError, /a block is required/)
    end
  end

  describe '#approved_roots' do
    it 'exposes canonical roots for both watched directories' do
      expect(listener.approved_roots).to contain_exactly(root_a, root_b)
    end
  end

  describe '#dispatch_changes' do
    before do
      listener.subscribe(root_a) { |m, a, r| events_a << [m, a, r] }
      listener.subscribe(root_b) { |m, a, r| events_b << [m, a, r] }
    end

    let(:squashed) do
      {
        modified: [
          [service_a.join('settings.yml').to_s, root_a],
          [service_b.join('settings.yml').to_s, root_b]
        ],
        added: [],
        removed: []
      }
    end

    it 'delivers each event only to the callback of its own root' do
      listener.dispatch_changes(squashed)

      expect(events_a).to eq([[[service_a.join('settings.yml').to_s], [], []]])
      expect(events_b).to eq([[[service_b.join('settings.yml').to_s], [], []]])
    end

    it 'keeps the legacy callback receiving every event in one call' do
      listener.dispatch_changes(squashed)

      expect(legacy_events.size).to eq(1)
      modified, = legacy_events.first
      expect(modified).to contain_exactly(
        service_a.join('settings.yml').to_s,
        service_b.join('settings.yml').to_s
      )
    end

    it 'does not invoke a root callback when its root has no changes' do
      listener.dispatch_changes(
        modified: [[service_a.join('settings.yml').to_s, root_a]],
        added: [],
        removed: []
      )

      expect(events_a.size).to eq(1)
      expect(events_b).to be_empty
    end

    context 'with an event whose root cannot be confirmed' do
      let(:squashed) do
        {
          modified: [['settings.yml', nil]],
          added: [],
          removed: []
        }
      end

      it 'keeps the event away from every root-scoped callback' do
        allow(Listen.logger).to receive(:warn)
        listener.dispatch_changes(squashed)

        expect(events_a).to be_empty
        expect(events_b).to be_empty
      end

      it 'still reports it through the legacy callback' do
        allow(Listen.logger).to receive(:warn)
        listener.dispatch_changes(squashed)

        expect(legacy_events).to eq([[['settings.yml'], [], []]])
      end

      it 'logs a diagnostic that locates the unconfirmable event' do
        log_output = StringIO.new
        original_logger = Listen.logger
        Listen.logger = Logger.new(log_output)
        begin
          listener.dispatch_changes(squashed)
        ensure
          Listen.logger = original_logger
        end

        expect(log_output.string).
          to include('unconfirmable root').and include('settings.yml')
      end
    end

    context 'with an event tagged to a root that is not approved' do
      let(:foreign_root) { Pathname.new('/definitely/not/watched') }

      it 'excludes it from root callbacks but keeps the legacy behavior' do
        allow(Listen.logger).to receive(:warn)
        listener.dispatch_changes(
          modified: [['settings.yml', foreign_root]],
          added: [],
          removed: []
        )

        expect(events_a).to be_empty
        expect(events_b).to be_empty
        expect(legacy_events).to eq([[['settings.yml'], [], []]])
      end
    end

    it 'rescues exceptions from a root callback without breaking dispatch' do
      listener.subscribe(root_a) { raise 'boom' }
      allow(Listen.logger).to receive(:error)

      expect { listener.dispatch_changes(squashed) }.not_to raise_error

      expect(events_b.size).to eq(1)
      expect(legacy_events.size).to eq(1)
    end
  end

  describe 'without a legacy block' do
    subject(:listener) { described_class.new(service_a.to_s, service_b.to_s) }

    it 'still dispatches to root-scoped callbacks' do
      received = []
      listener.subscribe(root_a) { |m, a, r| received << [m, a, r] }

      listener.dispatch_changes(
        modified: [['settings.yml', root_a]],
        added: [],
        removed: []
      )

      expect(received).to eq([[['settings.yml'], [], []]])
    end
  end
end
