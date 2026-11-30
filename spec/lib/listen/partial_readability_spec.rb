# frozen_string_literal: true

require 'fileutils'
require 'tmpdir'

RSpec.describe 'partial readability' do
  let(:faulty_fs) { Listen::Filesystem::Faulty.new }
  let(:root) { Pathname.new(@root).realpath }

  around do |example|
    Dir.mktmpdir('listen-partial-read') do |dir|
      @root = dir
      Listen::Filesystem.backend = faulty_fs
      example.run
      Listen::Filesystem.reset!
    end
  end

  def config(*parts)
    root.join(*parts)
  end

  def write(*parts, content:)
    path = config(*parts)
    path.dirname.mkpath
    path.write(content)
  end

  def deny_enumeration(*parts)
    faulty_fs.inject(config(*parts), Errno::EACCES, nil, ops: [:entries, :children])
  end

  def allow_enumeration(*parts)
    faulty_fs.clear(config(*parts))
  end

  def build_snapshot(silencer = Listen::Silencer.new, queue = Queue.new)
    record = Listen::Record.new(root, silencer)
    record.build
    [record, Listen::Change.new(Listen::Change::Config.new(queue, silencer), record)]
  end

  before do
    write('beta', 'db.yml', content: "database: primary\n")
    write('beta', 'secrets', 'token.yml', content: "token: v1\n")
    write('alpha', 'app.yml', content: "app: v1\n")
  end

  describe 'Record#build' do
    it 'keeps the previously approved subtree when it becomes unreadable' do
      record, = build_snapshot
      expect(record.coverage[:unreadable_paths]).to eq([])
      approved = record.file_data('beta/db.yml')

      deny_enumeration('beta')
      write('beta', 'db.yml', content: "database: replica\n")

      record.build

      coverage = record.coverage
      expect(coverage[:complete]).to be false
      expect(coverage[:scanned]).to be true
      expect(coverage[:unreadable_paths]).to eq(%w[beta])
      # The entry still remembered is the pre-outage one, not a guess.
      expect(record.file_data('beta/db.yml')).to eq(approved)
      expect(record.file_data('beta/secrets/token.yml')).not_to be_empty
    end

    it 'keeps incrementally confirmed entries of the readable tree during an outage' do
      record, = build_snapshot
      deny_enumeration('beta')
      record.build
      write('alpha', 'worker.yml', content: "worker: new\n")
      record.update_file('alpha/worker.yml', mtime: 7.7, mode: 0644, size: 12)

      expect(record.dir_entries('alpha')['worker.yml']).to eq(mtime: 7.7, mode: 0644, size: 12)
      expect(record.complete?).to be false
      expect(record.unreadable_paths).to eq(%w[beta])
    end

    it 'closes the gap and re-reads the subtree when it recovers' do
      record, = build_snapshot
      deny_enumeration('beta')
      record.build
      expect(record.unreadable_paths).to eq(%w[beta])

      allow_enumeration('beta')
      write('beta', 'db.yml', content: "database: replica # promoted\n")
      write('beta', 'secrets', 'extra.yml', content: "extra: new\n")

      record.build

      expect(record.coverage[:complete]).to be true
      expect(record.file_data('beta/db.yml')[:size]).to eq("database: replica # promoted\n".bytesize)
      expect(record.file_data('beta/secrets/extra.yml')[:size]).to eq(11)
      gap = record.coverage[:gaps].first
      expect(gap).to include(path: 'beta', closed_by: :readable, exception: 'Errno::EACCES')
      expect(gap[:closed_at]).to be >= gap[:opened_at]
    end

    it 'treats an entirely unreadable root as a single pending subtree' do
      record, = build_snapshot
      faulty_fs.inject(root, Errno::EACCES, nil, ops: [:entries, :children])

      record.build

      coverage = record.coverage
      expect(coverage[:complete]).to be false
      expect(coverage[:unreadable_paths]).to eq(['.'])
      # Approved pre-outage entries survive a top-level unreadable rebuild.
      expect(record.dir_entries('.').keys).to include('beta', 'alpha', 'beta/secrets')
      expect(record.file_data('beta/db.yml')[:size]).to eq("database: primary\n".bytesize)

      faulty_fs.clear(root)
      write('alpha', 'app.yml', content: "app: v2\n")
      record.build

      expect(record.coverage[:complete]).to be true
      expect(record.coverage[:gaps].first).to include(path: '.', closed_by: :readable)
    end

    it 'closes the gap as removed when the subtree disappears after an outage' do
      record, = build_snapshot
      deny_enumeration('beta')
      record.build
      expect(record.unreadable_paths).to eq(%w[beta])

      allow_enumeration('beta')
      FileUtils.rm_rf(config('beta'))
      record.build

      expect(record.coverage[:complete]).to be true
      expect(record.coverage[:unreadable_paths]).to eq([])
      expect(record.dir_entries('.')).to eq('alpha' => {})
      expect(record.coverage[:gaps].first).
        to include(path: 'beta', closed_by: :removed)
    end

    it 'reports a gap only once while it stays unreadable' do
      record, = build_snapshot
      deny_enumeration('beta')
      record.build
      record.build

      gaps = record.coverage[:gaps]
      expect(gaps.size).to eq(1)
      expect(gaps.first).to include(closed_at: nil)
      expect(record.unreadable_paths).to eq(%w[beta])
    end
  end

  describe 'Directory.scan through Change' do
    it 'freezes nested unreadable subtrees and still delivers readable-tree deltas' do
      events = Queue.new
      record, snapshot = build_snapshot(Listen::Silencer.new, events)

      deny_enumeration('beta')
      deny_enumeration('beta', 'secrets')
      write('beta', 'db.yml', content: "database: replica\n")
      write('beta', 'secrets', 'token.yml', content: "token: v2\n")
      write('alpha', 'app.yml', content: "app: v2\n")
      write('alpha', 'worker.yml', content: "worker: new\n")

      Listen::Directory.scan(snapshot, '.', recursive: true)

      expect(record.unreadable_paths).to eq(%w[beta beta/secrets])
      expect(record.coverage[:complete]).to be false
      # Approved pre-outage metadata is still there for the frozen subtree.
      expect(record.file_data('beta/db.yml')[:size]).to eq(18)
      expect(record.file_data('beta/secrets/token.yml')[:size]).to eq(10)
      # The readable tree was re-read normally.
      expect(record.file_data('alpha/worker.yml')[:size]).to eq("worker: new\n".bytesize)

      drained = []
      drained << events.pop until events.empty?
      readable = drained.select { |event| event[0] == :file }
      expect(readable.map { |event| event[3] })
        .to include('alpha/worker.yml').and(include('alpha/app.yml'))
      expect(readable.map { |event| event[3] }).not_to include('beta/secrets/extra.yml')

      allow_enumeration('beta')
      allow_enumeration('beta', 'secrets')
      write('beta', 'secrets', 'extra.yml', content: "extra: new\n")

      Listen::Directory.scan(snapshot, '.', recursive: true)

      expect(record.coverage[:complete]).to be true
      expect(record.file_data('beta/secrets/extra.yml')[:size]).to eq(11)
      gaps = record.coverage[:gaps]
      expect(gaps.map { |gap| gap[:path] }).to eq(%w[beta beta/secrets])
      expect(gaps).to all(include(closed_by: :readable))
    end
  end

  describe 'Listener#coverage' do
    let(:listener) do
      Listen::Listener.new(root.to_s,
                           force_polling: true,
                           latency: 10,
                           wait_for_delay: 0.05)
    end

    after { listener.stop }

    it 'reports nothing and is not complete before being started' do
      expect(listener.coverage).to eq({})
      expect(listener.complete?).to be false
    end

    it 'reports per-root completeness from the real adapter snapshots' do
      listener.start
      sleep 0.3

      expect(listener.coverage.keys).to eq([root.to_s])
      expect(listener.coverage.values.first).to include(complete: true, unreadable_paths: [])

      deny_enumeration('beta')
      snapshot = listener.instance_variable_get(:@backend).snapshots.values.first
      Listen::Directory.scan(snapshot, '.', recursive: true)

      status = listener.coverage[root.to_s]
      expect(status[:complete]).to be false
      expect(status[:unreadable_paths]).to eq(%w[beta])
      expect(status[:gaps].first).to include(path: 'beta', closed_at: nil)
      expect(listener.complete?).to be false

      allow_enumeration('beta')
      Listen::Directory.scan(snapshot, '.', recursive: true)

      status = listener.coverage[root.to_s]
      expect(status[:complete]).to be true
      expect(status[:unreadable_paths]).to eq([])
      expect(status[:gaps].first).to include(closed_by: :readable)
      expect(listener.complete?).to be true
    end
  end

  describe 'Filesystem::Faulty' do
    it 'only faults the requested operation for the exact path' do
      write('beta', 'db.yml', content: "x")
      faulty_fs.inject(config('beta'), Errno::EACCES, nil, ops: [:children])

      expect { faulty_fs.children(config('beta')) }.to raise_error(Errno::EACCES)
      expect(faulty_fs.lstat(config('beta'))).to be_a(File::Stat)
      expect(faulty_fs.children(config('alpha'))).to be_a(Array)

      faulty_fs.clear(config('beta'))
      expect(faulty_fs.children(config('beta'))).to be_a(Array)
    end

    it 'raises a subclass-friendly Errno with the injected message' do
      faulty_fs.inject(config('beta'), Errno::EPERM, 'maintenance ACL')

      expect { faulty_fs.children(config('beta')) }.
        to raise_error(Errno::EPERM, /maintenance ACL/)
    end
  end

  describe 'Record#mark_unreadable' do
    subject(:record) { Listen::Record.new(root, Listen::Silencer.new) }

    it 'records the error class and the wall-clock window' do
      error = Errno::EPERM.new('operation not permitted')
      gap = record.mark_unreadable('beta', error)
      expect(gap[:path]).to eq('beta')
      expect(gap[:exception]).to eq('Errno::EPERM')
      expect(gap[:reason]).to include('operation not permitted')
      expect(gap[:opened_at]).to be_a(Numeric)

      record.mark_readable('beta')
      stored = record.coverage[:gaps].first
      expect(stored[:closed_by]).to eq(:readable)
      expect(stored[:closed_at]).to be >= stored[:opened_at]
    end
  end
end
