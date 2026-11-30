# frozen_string_literal: true

RSpec.describe 'Listen directory handover', acceptance: true do
  let!(:fixture) { HandoverFixture.new }

  after do
    @listener&.stop
    fixture.cleanup
  end

  # Collects only observed batches (the public callback plus its sources), so
  # each entry in the returned array is one real delivery.
  def start_listener(options = {})
    delivered = []
    listener = Listen.to(
      fixture.old_root,
      {
        latency: 0.1, wait_for_delay: 0.05,
        force_polling: options.delete(:force_polling) { true }
      }.merge(options)
    ) do |_modified, _added, _removed|
      # Public callback still receives the familiar three arrays; delivery
      # order is captured by the observer below.
    end
    listener.batch_observer = lambda do |batch|
      delivered << {
        modified: batch[:modified].map { |p| fixture.relative(p) },
        added: batch[:added].map { |p| fixture.relative(p) },
        removed: batch[:removed].map { |p| fixture.relative(p) },
        sources: batch[:sources].map do |s|
          [fixture.relative(s[:root]), s[:generation]]
        end
      }
    end
    listener.start
    [listener, delivered]
  end

  # Waits for a predicate while the listener threads keep running. Polling
  # snapshots may need several latency windows before a change settles.
  def eventually(timeout: 10.0)
    deadline = Listen::MonotonicTime.now + timeout
    until yield
      raise "condition not met within #{timeout}s" if Listen::MonotonicTime.now > deadline
      sleep 0.05
    end
  end

  # Writes only when the content actually changes, so polling scans cannot
  # produce a second modification merely because the file was rewritten.
  def replace(tree, name, contents)
    path = File.join(tree, name)
    return if File.file?(path) && File.read(path) == contents

    File.write(path, contents)
  end

  it 'keeps pre-switch and in-flight batches attributed to their own roots' do
    fixture.write(fixture.old_root, 'old.conf', 'old-v1')
    fixture.write(fixture.new_root, 'new.conf', 'new-v1')

    @listener, delivered = start_listener
    eventually { @listener.processing? }

    # Modification before the switch: must be delivered for the old root.
    replace(fixture.old_root, 'old.conf', 'old-v2-modified-before-switch')
    eventually do
      delivered.any? { |batch| batch[:modified].include?('config-old/old.conf') }
    end

    staged = @listener.prepare_handover(fixture.new_root)
    expect(staged.state).to eq(:ready)
    expect(staged.root).to eq(fixture.new_root)
    expect(staged.previous_root).to eq(fixture.old_root)
    expect(staged.tree.keys).to eq(['new.conf'])
    expect(staged.file_count).to eq(1)
    expect(@listener.baseline_generation).to be_nil
    expect(staged.complete?).to be(true)
    expect(staged).to be_ready
    expect(staged).not_to be_failed

    # Modification during the switch: after the staged scan, before publish.
    replace(fixture.new_root, 'new.conf', 'new-v2-during-switch')

    published = @listener.publish_handover
    expect(published.state).to eq(:published)
    expect(@listener.generation).to eq(1)
    expect(@listener.baseline_generation).to eq(1)

    # No batch is attributed to both roots, and the staged full scan is not
    # delivered as an "added" batch on the new root.
    expect(delivered.map { |b| b[:sources].uniq.length }).to all(eq(1))
    new_added = delivered.
      select { |b| b[:sources] == [['config-new', 1]] }.
      flat_map { |b| b[:added] }
    expect(new_added).not_to include('config-new/new.conf')

    eventually do
      delivered.any? do |batch|
        batch[:sources] == [['config-new', 1]] &&
          batch[:modified].include?('config-new/new.conf')
      end
    end

    in_flight = delivered.find do |batch|
      batch[:sources] == [['config-new', 1]] &&
        batch[:modified].include?('config-new/new.conf')
    end
    expect(in_flight).to include(added: [], removed: [])

    old_batches = delivered.select { |b| b[:sources]&.any? { |root, _| root == 'config-old' } }
    expect(old_batches).to all(include(sources: [['config-old', 0]]))
    expect(old_batches.map { |b| b[:modified] }).to include(['config-old/old.conf'])
  end

  it 'marks a failed full scan explicitly and only publishes after a retry succeeds' do
    fixture.write(fixture.old_root, 'old.conf', 'old-v1')
    fixture.write(fixture.new_root, 'new.conf', 'new-v1')

    @listener, delivered = start_listener
    eventually { @listener.processing? }

    # Simulate a transient scan failure: the new root is missing at scan time.
    FileUtils.mv(fixture.new_root, "#{fixture.new_root}.away")

    expect do
      @listener.prepare_handover(fixture.new_root)
    end.to raise_error(Listen::Error::IncompleteBaseline, /full scan/)

    # Old root is still watched after the failed attempt.
    replace(fixture.old_root, 'old.conf', 'old-v2-before-retry-and-longer')
    eventually do
      delivered.any? { |batch| batch[:modified].include?('config-old/old.conf') }
    end

    failed = @listener.handover_snapshot
    expect(failed.state).to eq(:failed)
    expect(failed).to be_failed
    expect(failed).not_to be_ready
    expect(failed).not_to be_complete
    expect(failed.error).to be_a(StandardError)
    expect(failed.error).to be_an(Errno::ENOENT)
    expect(@listener.baseline_generation).to be_nil

    # Publishing a failed scan is refused and ownership does not move.
    expect { @listener.publish_handover }.to raise_error(
      Listen::Error::IncompleteBaseline, /not ready|incomplete/
    )
    expect(@listener.generation).to eq(0)
    expect(@listener.baseline_generation).to be_nil

    FileUtils.mv("#{fixture.new_root}.away", fixture.new_root)
    retried = @listener.prepare_handover(fixture.new_root)
    expect(retried.state).to eq(:ready)

    # Mid-switch modification after the successful retry.
    replace(fixture.new_root, 'new.conf', 'new-v2-after-retry')
    @listener.publish_handover

    expect(@listener.generation).to eq(1)
    expect(@listener.baseline_generation).to eq(1)

    eventually do
      delivered.any? do |batch|
        batch[:sources] == [['config-new', 1]] &&
          batch[:modified].include?('config-new/new.conf')
      end
    end

    eventually do
      delivered.any? do |batch|
        batch[:modified].include?('config-old/old.conf')
      end
    end
    old_attribution = delivered.filter_map do |batch|
      batch[:sources] if batch[:modified].include?('config-old/old.conf')
    end
    expect(old_attribution).not_to be_empty
    expect(old_attribution).to all(eq([['config-old', 0]]))
  end

  it 'drains queued old-root events before publishing the new baseline' do
    fixture.write(fixture.old_root, 'old.conf', 'old-v1')
    fixture.write(fixture.new_root, 'new.conf', 'new-v1')

    @listener, delivered = start_listener
    eventually { @listener.processing? }

    # Pause delivery so an old-root event is generated while the processor
    # is blocked. Publishing from a paused listener is refused.
    @listener.pause
    replace(fixture.old_root, 'old.conf', 'old-v2-while-paused-and-longer')
    sleep 1.2

    expect { @listener.publish_handover(flush_timeout: 0.2) }.
      to raise_error(Listen::Error::HandoverState, /cannot publish/)

    staged = @listener.prepare_handover(fixture.new_root)
    expect(staged.state).to eq(:ready)

    # Resume and publish immediately: the flush barrier must let the held
    # old-root event (already popped by the processor) reach the callback
    # before the new generation takes over.
    @listener.start
    @listener.publish_handover
    expect(@listener.baseline_generation).to eq(1)

    eventually do
      delivered.any? do |batch|
        batch[:modified].include?('config-old/old.conf')
      end
    end

    old_batch = delivered.find { |b| b[:modified].include?('config-old/old.conf') }
    expect(old_batch[:sources]).to eq([['config-old', 0]])
    expect(old_batch[:modified]).to include('config-old/old.conf')

    # A post-publish change is delivered as a new-generation batch.
    replace(fixture.new_root, 'new.conf', 'new-v2-after-publish')
    eventually do
      delivered.any? do |batch|
        batch[:sources] == [['config-new', 1]] &&
          batch[:modified].include?('config-new/new.conf')
      end
    end
  end
end
