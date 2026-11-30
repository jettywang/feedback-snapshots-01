# frozen_string_literal: true

# Standalone spec: it does not rely on spec_helper (the feedback bundle omits
# coveralls, which spec_helper loads under CI). Run with:
#   .feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null \
#     -r listen/run_control spec/lib/listen/run_control_spec.rb

RSpec.describe Listen::RunControl do
  RB_RULE = /\.rb\z/.freeze
  MD_RULE = /\.md\z/.freeze

  def build_controller(initial = [RB_RULE], &callback)
    clock = Listen::RunControl::FakeClock.new(0)
    published = []
    controller = Listen::RunControl::Controller.new(initial, clock: clock, &(callback || proc { |event| published << event.label }))
    [controller, clock, published]
  end

  describe Listen::RunControl::FakeClock do
    it 'advances deterministically and never moves backward' do
      clock = Listen::RunControl::FakeClock.new(3)
      expect(clock.now).to eq(3)
      clock.advance(2).advance(5)
      expect(clock.now).to eq(10)
      expect { clock.advance(-1) }.to raise_error(ArgumentError)
    end
  end

  describe Listen::RunControl::RuleBook do
    it 'stamps the first generation at g1 and judges files against includes' do
      clock = Listen::RunControl::FakeClock.new(0)
      book = Listen::RunControl::RuleBook.new([RB_RULE], clock: clock)
      expect(book.current.number).to eq(1)
      expect(book.current.accept?('a.rb', :file)).to be(true)
      expect(book.current.accept?('a.md', :file)).to be(false)
      expect(book.current.accept?('src', :dir)).to be(true)
    end

    it 'publishes a new generation on change and keeps history explainable' do
      clock = Listen::RunControl::FakeClock.new(0)
      book = Listen::RunControl::RuleBook.new([RB_RULE], clock: clock)
      clock.advance(4)
      new_gen = book.update([MD_RULE])

      expect(new_gen.number).to eq(2)
      expect(new_gen.effective_at).to eq(4)
      expect(book.current).to eq(new_gen)
      expect(book.generation(1).includes).to eq([RB_RULE])
      expect(book.current.accept?('a.md', :file)).to be(true)
    end

    it 'treats a redundant identical update as a no-op' do
      clock = Listen::RunControl::FakeClock.new(0)
      book = Listen::RunControl::RuleBook.new([RB_RULE], clock: clock)
      expect(book.update([RB_RULE])).to eq(book.current)
      expect(book.current.number).to eq(1)
    end
  end

  describe 'checkpoint A (ingest)' do
    it 'tags accepted events with the current rule generation and batch' do
      controller, _clock, _published = build_controller
      event = controller.ingest(:file, :modified, 'app.rb')

      expect(event.generation).to eq(1)
      expect(event.batch_id).to eq('batch-g1')
      expect(controller.queue.size).to eq(1)
    end

    it 'rejects events that do not match the current include list without queueing' do
      controller, _clock, _published = build_controller
      rejected = controller.ingest(:file, :added, 'notes.md')

      expect(rejected).to be_nil
      expect(controller.queue).to be_empty
      expect(controller.audit.entries.map { |entry| entry[:kind] }).to include(:reject)
    end

    it 'always admits ordinary directory changes' do
      controller, _clock, _published = build_controller
      event = controller.ingest(:dir, :modified, 'src')
      expect(event.generation).to eq(1)
      expect(controller.queue.size).to eq(1)
    end

    it 'judges post-switch events against the new generation' do
      controller, _clock, _published = build_controller
      controller.update_rules([MD_RULE], mode: described_class::Controller::NORMAL)

      expect(controller.ingest(:file, :added, 'README.md').generation).to eq(2)
      expect(controller.ingest(:file, :modified, 'app.rb')).to be_nil
    end
  end

  describe 'normal switchover' do
    it 'drains already-approved old batches alongside new-generation events' do
      controller, _clock, published = build_controller
      old1 = controller.ingest(:file, :modified, 'app.rb')
      old2 = controller.ingest(:file, :added, 'worker.rb')

      controller.update_rules([MD_RULE], mode: described_class::Controller::NORMAL)
      new_event = controller.ingest(:file, :added, 'README.md')
      dir_event = controller.ingest(:dir, :modified, 'src')

      expect(controller.paused?).to be(false)
      expect([old1.batch_id, old2.batch_id]).to all(eq('batch-g1'))
      expect(new_event.batch_id).to eq('batch-g2')
      expect(dir_event.batch_id).to eq('batch-g2')

      controller.dispatch

      expect(published).to eq(
        [
          'modified:app.rb[batch-g1]',
          'added:worker.rb[batch-g1]',
          'added:README.md[batch-g2]',
          'modified:src[batch-g2]'
        ]
      )
    end

    it 'records the rule switch with the batches parked at the boundary' do
      controller, _clock, _published = build_controller
      controller.ingest(:file, :modified, 'app.rb')
      controller.update_rules([MD_RULE], mode: described_class::Controller::NORMAL)

      switch = controller.audit.entries.find { |entry| entry[:kind] == :rule_switch }
      expect(switch[:mode]).to eq(:normal)
      expect(switch[:from]).to eq('g1')
      expect(switch[:to]).to eq('g2')
      expect(switch[:parked_batches]).to eq(['batch-g1'])
    end
  end

  describe 'emergency pause' do
    it 'records affected batches and drops their public callbacks at checkpoint B' do
      controller, _clock, published = build_controller
      controller.ingest(:file, :modified, 'app.rb')
      controller.ingest(:file, :added, 'worker.rb')

      controller.update_rules([MD_RULE], mode: described_class::Controller::EMERGENCY)

      expect(controller.paused?).to be(true)
      expect(controller.quarantined?('batch-g1')).to be(true)

      # Events admitted under the new rules while paused stay parked.
      controller.ingest(:file, :added, 'README.md')
      controller.ingest(:dir, :modified, 'src')

      emitted = controller.dispatch
      expect(emitted).to eq([])
      expect(published).to eq([])
      expect(controller.audit.dropped_labels).to contain_exactly(
        'modified:app.rb[batch-g1]',
        'added:worker.rb[batch-g1]'
      )
      # New-rule events were re-parked, not published and not dropped.
      expect(controller.queue.size).to eq(2)
    end

    it 'resumes under current rules and delivers ordinary directory changes' do
      controller, _clock, published = build_controller
      controller.ingest(:file, :modified, 'app.rb')
      controller.update_rules([MD_RULE], mode: described_class::Controller::EMERGENCY)
      controller.ingest(:file, :added, 'README.md')
      controller.ingest(:dir, :modified, 'src')
      controller.dispatch

      controller.resume
      expect(controller.paused?).to be(false)
      expect(controller.quarantined?('batch-g1')).to be(false)

      controller.ingest(:dir, :modified, 'config')
      controller.ingest(:file, :added, 'CHANGELOG.md')
      controller.dispatch

      expect(published).to eq(
        [
          'added:README.md[batch-g2]',
          'modified:src[batch-g2]',
          'modified:config[batch-g2]',
          'added:CHANGELOG.md[batch-g2]'
        ]
      )
      expect(published).not_to include(a_string_including('batch-g1'))
    end

    it 'purges a still-parked quarantined batch when resuming' do
      controller, _clock, published = build_controller
      controller.ingest(:file, :modified, 'app.rb')
      controller.ingest(:file, :added, 'worker.rb')
      controller.update_rules([MD_RULE], mode: described_class::Controller::EMERGENCY)

      # No dispatch while paused: the batch is still parked.
      expect(controller.queue.batches).to eq(['batch-g1'])
      controller.resume

      expect(controller.queue).to be_empty
      expect(controller.audit.dropped_labels).to contain_exactly(
        'modified:app.rb[batch-g1]',
        'added:worker.rb[batch-g1]'
      )

      controller.ingest(:file, :added, 'README.md')
      controller.ingest(:dir, :modified, 'src')
      controller.dispatch
      expect(published).to eq(
        ['added:README.md[batch-g2]', 'modified:src[batch-g2]']
      )
    end

    it 'refuses to resume when not paused' do
      controller, _clock, _published = build_controller
      expect { controller.resume }.to raise_error(/not paused/)
    end
  end

  describe 'audit trail with the fake clock' do
    it 'orders every decision by fake time and names generation and batch' do
      controller, clock, _published = build_controller
      controller.ingest(:file, :modified, 'app.rb')
      clock.advance(3)
      controller.update_rules([MD_RULE], mode: described_class::Controller::EMERGENCY)

      kinds = controller.audit.entries
      expect(kinds.first[:at]).to eq(0)
      expect(kinds.first[:kind]).to eq(:ingest)
      expect(kinds.first[:batch]).to eq('batch-g1')

      pause = kinds.find { |entry| entry[:kind] == :emergency_pause }
      expect(pause[:at]).to eq(3)
      expect(pause[:affected_batches]).to eq(['batch-g1'])
    end
  end
end
