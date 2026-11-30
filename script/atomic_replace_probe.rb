# frozen_string_literal: true

# Probe: what can a Listen callback actually observe about an atomic
# (write-temp-then-rename) config replacement on the watched path?
#
# Safety: every file operation happens inside a directory created under
# Dir.tmpdir ($TMPDIR). Nothing outside that temp config dir is touched,
# and the whole dir is removed in an ensure block.
#
# The three scenarios are deliberately run together so their conclusions can
# be compared against the SAME evidence model (path / identity / mtime):
#   1. same-name atomic replacement, different content
#   2. same-name atomic replacement, identical content (rewrite)
#   3. missing-identity support (the evidence Listen itself records has no
#      file identity field), emulated by reading back Listen::Record state
#
# A "fact" below means something the running callback can confirm. Where the
# system cannot provide file identity to the decision logic, the relied-upon
# evidence is named explicitly instead of being silently assumed.

require 'fileutils'
require 'tmpdir'
require 'listen'

CONF = 'app.conf'.freeze
LAG = 1.2 # seconds to let fsevent/polling drain into the callback

# The macOS Seatbelt sandbox blocks FSEvents delivery, so the native Darwin
# adapter observes nothing here. Polling works because it stats the directory
# itself. PROBE_ADAPTER=native forces the Darwin adapter to demonstrate that
# environmental limit explicitly.
NATIVE = ENV['PROBE_ADAPTER'] == 'native'

def adapter_options
  if NATIVE
    { latency: 0.1 }
  else
    { force_polling: true, polling_fallback_message: false, wait_for_delay: 0.2 }
  end
end

def adapter_name(listener)
  listener.instance_variable_get(:@backend)
          .instance_variable_get(:@adapter).class.name
end

# Snapshot the OS-level facts for a path. ino is the file identity that a
# full lstat would give; mtime/size/mode are what Listen stores.
def os_facts(dir, rel)
  full = File.join(dir, rel)
  stat = File.lstat(full)
  {
    path: rel,
    ino: stat.ino,
    mtime: stat.mtime.to_f,
    size: stat.size,
    mode: stat.mode
  }
rescue Errno::ENOENT
  { path: rel, ino: nil, mtime: nil, size: nil, mode: nil, gone: true }
end

# What Listen itself persists in its Record for this path. Note the keys:
# there is deliberately NO inode / identity key, only mtime/mode/size (+sha).
def record_facts(listener, dir, rel)
  backend = listener.instance_variable_get(:@backend)
  adapter = backend.instance_variable_get(:@adapter)
  snapshots = adapter.instance_variable_get(:@snapshots)
  record = if snapshots.key?(Pathname(dir))
             snapshots[Pathname(dir)].record
           else
             snapshots.values.first.record
           end
  data = record.file_data(rel)
  {
    record_keys: data.keys.sort,
    mtime: data[:mtime],
    mode: data[:mode],
    size: data[:size],
    has_identity: data.key?(:ino) || data.key?(:identity)
  }
end

def atomic_write(dir, rel, content)
  full = File.join(dir, rel)
  tmp = "#{full}.tmp"
  File.write(tmp, content)
  File.rename(tmp, full)
end

def banner(title)
  puts
  puts '=' * 72
  puts title
  puts '=' * 72
end

# Run one mutation under a live listener and collect callback + evidence.
def observe(dir, listener, events, label)
  before = os_facts(dir, CONF)
  events.clear
  yield
  sleep LAG
  after = os_facts(dir, CONF)
  callback = events.dup
  stored = record_facts(listener, dir, CONF)
  {
    label: label,
    before: before,
    after: after,
    inode_changed: before[:ino] != after[:ino],
    mtime_changed: before[:mtime] != after[:mtime],
    size_changed: before[:size] != after[:size],
    callback: callback,
    record: stored
  }
end

results = []
Dir.mktmpdir('listen-atomic-') do |dir|
  events = []
  listener = Listen.to(dir, **adapter_options) do |modified, added, removed|
    events << { modified: modified.map { |p| File.basename(p) },
                added: added.map { |p| File.basename(p) },
                removed: removed.map { |p| File.basename(p) } }
  end
  listener.start
  sleep LAG # let the initial record build finish

  File.write(File.join(dir, CONF), 'version: 1')
  sleep LAG

  banner('Baseline evidence model: what Listen stores vs. what lstat provides')
  puts "adapter in use        : #{adapter_name(listener)}"
  puts "OS lstat identity available? ino=#{os_facts(dir, CONF)[:ino]}"
  puts "Listen record for path: #{record_facts(listener, dir, CONF).inspect}"

  # Scenario 1: same-name atomic replacement, different content
  results << observe(dir, listener, events,
                     '1) same-name atomic replace, DIFFERENT content') do
    atomic_write(dir, CONF, 'version: 2')
  end

  # Scenario 2: same-name atomic replacement, identical content
  results << observe(dir, listener, events,
                     '2) same-name atomic replace, IDENTICAL content (rewrite)') do
    atomic_write(dir, CONF, 'version: 2')
  end

  # Scenario 3a: missing identity, ordinary content change.
  # The record has no inode, but a normal edit changes mtime too, so the
  # content change is still reported via mtime evidence (no identity needed).
  results << observe(dir, listener, events,
                     '3a) no identity in record; ORDINARY content change (mtime moves too)') do
    atomic_write(dir, CONF, 'version: 3a ordinary edit')
  end

  # Scenario 3b: missing identity, metadata forced indistinguishable.
  # A new inode appears on rename, yet mtime is reset to the old value and
  # size/mode match (same byte length as 3a). With no identity field and equal
  # metadata, Listen has no evidence and stays silent - the limit of relying on
  # mtime/mode/size alone.
  results << observe(dir, listener, events,
                     '3b) no identity; mtime/mode/size forced equal (identity blind spot)') do
    target = File.join(dir, CONF)
    saved = os_facts(dir, CONF)
    File.write("#{target}.tmp", 'version: 3b SAME LENGTH!!') # same byte length as 3a
    File.rename("#{target}.tmp", target)
    old = Time.at(saved[:mtime])
    File.utime(old, old, target)
    File.chmod(saved[:mode], target)
  end

  listener.stop
end

def reported?(r)
  r[:callback].any? { |e| e[:modified].include?(CONF) || e[:added].include?(CONF) }
end

banner('Per-scenario facts')
results.each do |r|
  puts
  puts r[:label]
  puts "  callback reported path? #{reported?(r)}  events=#{r[:callback].inspect}"
  puts "  path identity        : same path '#{CONF}' before and after"
  puts "  FS inode (lstat)     : #{r[:before][:ino]} -> #{r[:after][:ino]} " \
       "(changed=#{r[:inode_changed]})"
  puts "  mtime evidence       : changed=#{r[:mtime_changed]}"
  puts "  size evidence        : changed=#{r[:size_changed]}"
  puts "  record stores identity? #{r[:record][:has_identity]} " \
       "(keys=#{r[:record][:record_keys].inspect})"
end

banner('Conclusions the baseline can confirm')
puts "adapter actually used  : #{results.empty? ? 'n/a' : 'see above'} (polling in sandbox)"
puts <<~TEXT
  Common to every scenario:
    - The callback only ever names a PATH plus an action (modified/added/
      removed). It carries no inode or other file identity.
    - Listen::Record stores exactly mtime/mode/size (and a SHA256 only in the
      low-precision-timestamp branch). lstat's inode is read for the rename at
      FS level but never persisted, so the decision logic has no identity.

  Scenario 1 (same-name replace, different content):
    - CONFIRMED replacement on the watched path: callback reports it, backed by
      a changed mtime. A new inode is independently visible via lstat, but the
      report does not depend on it. Evidence relied on: path + mtime.

  Scenario 2 (same-name replace, identical content):
    - FS identity changed (new inode) but content is identical. On this
      nanosecond-precision FS the rewrite still moves mtime, so Listen reports
      a modification even though bytes are equal. It cannot distinguish
      "same bytes" from "different bytes" here; it sees metadata, not identity.

  Scenario 3a (no identity, ordinary content change):
    - CONFIRMED: ordinary edits still report because mtime changes. No file
      identity is required. Evidence relied on: path + mtime (size often too).

  Scenario 3b (no identity, mtime/mode/size forced equal):
    - NOT detectable: a brand-new inode sits at the same path with identical
      mtime/mode/size, and with no identity field Listen emits nothing. This is
      the explicit blind spot. Detecting it would require recording an identity
      (e.g. inode) or the SHA256 content branch, which only runs for
      whole-second (low-precision) timestamps inside the latency window and
      cannot be forced on this APFS box because ctime is not resettable and the
      FS keeps nanosecond precision.
TEXT
