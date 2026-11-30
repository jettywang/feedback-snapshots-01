# frozen_string_literal: true

require 'tmpdir'

# Deterministic, end-to-end check of the audit trail using a synthetic adapter
# queue. It drives the real Event::Queue -> Event::Processor -> QueueOptimizer
# pipeline without spawning a native adapter or sleeping.
RSpec.describe 'Listen audit trail (synthetic adapter queue)' do
  let(:normal_calls) { [] }
  let(:audit_calls) { [] }

  let(:normal_block) { proc { |modified, added, removed| normal_calls << [modified, added, removed] } }
  let(:audit_block) { proc { |hash, audit| audit_calls << [hash, audit] } }

  def build_processor(root, &block)
    silencer = Listen::Silencer.new(ignore: /ignored/)
    queue = Listen::Event::Queue.new(Listen::Event::Queue::Config.new(false))
    optimizer_config = Listen::QueueOptimizer::Config.new(nil, silencer)
    optimizer = Listen::QueueOptimizer.new(optimizer_config)

    config = Listen::Event::Config.new(
      nil,
      queue,
      optimizer,
      0,
      audit_block: audit_block,
      adapter_name: 'Listen::Adapter::Synthetic',
      root: root,
      &block
    )
    reasons = Queue.new
    [Listen::Event::Processor.new(config, reasons), queue]
  end

  def enqueue(queue, root, type, change, rel_path, options = nil)
    queue << [type, change, Pathname.new(root), rel_path, options]
  end

  it 'keeps two distinct fact records for an identical modified final state' do
    Dir.mktmpdir do |root|
      File.write(File.join(root, 'a.txt'), 'v1')
      File.write(File.join(root, 'b.txt'), 'v1')

      processor, queue = build_processor(root, &normal_block)

      # Batch 1: paired editor save for a.txt (silenced temp moved onto target)
      enqueue(queue, root, :file, :moved_from, 'ignored.tmp', cookie: 1)
      enqueue(queue, root, :file, :moved_to, 'a.txt', cookie: 1)

      # Batch 2: ordinary delete then re-add for b.txt
      enqueue(queue, root, :file, :removed, 'b.txt')
      enqueue(queue, root, :file, :added, 'b.txt')

      first = queue.pop
      processor.send(:_process_changes, first)

      # The ordinary callback only ever sees the deduplicated final lists.
      expect(normal_calls.size).to eq(1)
      modified, added, removed = normal_calls.first
      expect(modified.sort).to eq(%W[#{root}/a.txt #{root}/b.txt])
      expect(added).to eq([])
      expect(removed).to eq([])

      expect(audit_calls.size).to eq(1)
      hash, audit = audit_calls.first

      # Same final state exposed to the audit consumer.
      expect(hash[:modified].sort).to eq(modified.sort)

      facts = audit.for_change(:modified).sort_by(&:path)
      expect(facts.map(&:path)).to eq(%W[#{root}/a.txt #{root}/b.txt])

      editor_fact, pair_fact = facts

      expect(editor_fact.rule).to eq(:editor_rename)
      expect(editor_fact.events.map { |event| event[:change] }).
        to eq(%i[moved_from moved_to])
      expect(editor_fact.events.first[:silenced]).to eq(true)

      expect(pair_fact.rule).to eq(:add_remove_pair)
      expect(pair_fact.events.map { |event| event[:change] }).
        to eq(%i[removed added])

      # Same terminal state, two different pieces of evidence.
      expect(editor_fact).not_to eq(pair_fact)

      # Both conclusions rely on current existence, which is flagged.
      expect(facts).to all(be_existence_based)

      # Evidence is bound to its origin adapter and root.
      expect(facts.map(&:adapter).uniq).to eq(['Listen::Adapter::Synthetic'])
      expect(facts.map(&:root).uniq).to eq([root])

      # Reception order is preserved within each fact.
      expect(editor_fact.events.map { |event| event[:sequence] }).to eq([0, 1])
      expect(pair_fact.events.map { |event| event[:sequence] }).to eq([2, 3])
    end
  end

  it 'lets a consumer select only the lightweight audit callback' do
    Dir.mktmpdir do |root|
      File.write(File.join(root, 'c.txt'), 'v1')
      processor, queue = build_processor(root) # no normal block

      enqueue(queue, root, :file, :modified, 'c.txt')
      processor.send(:_process_changes, queue.pop)

      expect(normal_calls).to be_empty
      expect(audit_calls.size).to eq(1)
      _hash, audit = audit_calls.first
      fact = audit.for_change(:modified).first
      expect(fact.path).to eq("#{root}/c.txt")
      expect(fact.basis).to eq(:event_sequence)
      expect(fact).not_to be_existence_based
    end
  end
end
