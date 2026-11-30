# frozen_string_literal: true

require 'tmpdir'

# Baseline for atomic (write-temp-then-rename) config replacement.
#
# These examples only ever touch files inside a Dir.mktmpdir directory and
# remove it afterwards. They force the polling adapter on purpose so they do
# not depend on native FSEvents (which is not delivered inside the macOS
# Seatbelt sandbox used to run this suite).
#
# The judgement always combines three kinds of evidence:
#   * path    - what the callback actually names (modified/added/removed)
#   * identity - lstat inode before/after (visible at FS level, but NOT stored
#                in Listen::Record, so unavailable to the decision logic)
#   * mtime   - together with mode/size, what Listen actually compares
RSpec.describe 'atomic config replacement', acceptance: true do
  let(:conf) { 'app.conf' }
  let(:lag) { 1.4 }

  def lstat_facts(dir, rel)
    st = File.lstat(File.join(dir, rel))
    { ino: st.ino, mtime: st.mtime.to_f, mode: st.mode, size: st.size }
  end

  def record_keys(listener, dir, rel)
    adapter = listener.instance_variable_get(:@backend)
                      .instance_variable_get(:@adapter)
    record = adapter.instance_variable_get(:@snapshots).values.first.record
    record.file_data(rel).keys.sort
  end

  def atomic_write(dir, rel, content)
    full = File.join(dir, rel)
    File.write("#{full}.tmp", content)
    File.rename("#{full}.tmp", full)
  end

  def start_listener(dir, events)
    Listen.to(dir,
              force_polling: true,
              polling_fallback_message: false,
              wait_for_delay: 0.2) do |modified, added, removed|
      events << {
        modified: modified.map { |p| File.basename(p) },
        added: added.map { |p| File.basename(p) },
        removed: removed.map { |p| File.basename(p) }
      }
    end.tap(&:start)
  end

  around do |example|
    Dir.mktmpdir('listen-atomic-') do |dir|
      @dir = dir
      example.run
    end
  end

  before do
    @events = []
    @listener = start_listener(@dir, @events)
    sleep lag
    File.write(File.join(@dir, conf), 'version: 1')
    sleep lag
    @events.clear
  end

  after { @listener.stop }

  it 'stores no file identity, only mtime/mode/size evidence' do
    expect(record_keys(@listener, @dir, conf)).to match_array(%i[mode mtime size])
  end

  context 'same-name replacement' do
    it 'reports a different-content replace via path + mtime (identity unused)' do
      before = lstat_facts(@dir, conf)
      atomic_write(@dir, conf, 'version: 2')
      sleep lag
      after = lstat_facts(@dir, conf)

      expect(after[:ino]).not_to eq(before[:ino]) # FS identity actually changed
      expect(@events).to include(a_hash_including(modified: [conf]))
    end

    it 'reports an identical-content rewrite from mtime, not from identity' do
      before = lstat_facts(@dir, conf)
      atomic_write(@dir, conf, 'version: 2') # same bytes as the prior write
      sleep lag
      after = lstat_facts(@dir, conf)

      expect(after[:ino]).not_to eq(before[:ino])
      expect(after[:mtime]).not_to eq(before[:mtime])
      expect(@events).to include(a_hash_including(modified: [conf]))
    end
  end

  context 'without file identity support' do
    it 'still reports an ordinary content change through mtime evidence' do
      atomic_write(@dir, conf, 'version: 3a ordinary edit')
      sleep lag

      expect(@events).to include(a_hash_including(modified: [conf]))
      expect(record_keys(@listener, @dir, conf)).not_to include(:ino)
    end

    it 'is blind to a swap whose mtime/mode/size are forced equal' do
      saved = lstat_facts(@dir, conf)
      atomic_write(@dir, conf, 'version: 9') # same byte length as 'version: 1'
      target = File.join(@dir, conf)
      old = Time.at(saved[:mtime])
      File.utime(old, old, target)
      File.chmod(saved[:mode], target)
      sleep lag
      after = lstat_facts(@dir, conf)

      expect(after[:ino]).not_to eq(saved[:ino]) # a different file sits at the path
      expect(after[:mtime]).to eq(saved[:mtime])
      expect(after[:mode]).to eq(saved[:mode])
      expect(after[:size]).to eq(saved[:size])
      expect(@events).to be_empty # no identity field => nothing to report
    end
  end
end
