# frozen-string-literal: true

# Regression specs for Sequel::SQLite::SnapshotPager (FB-20261209-SS-W38).
#
# The exhaustive concurrency / crash / RSS / P99 drill lives in
# acceptance/w38/accept.rb (run via .feedback/ruby-env.sh). This file covers
# the library contract directly. It uses only the classic Minitest::Test API
# so it runs on minitest 5 and 6:
#
#   bash .feedback/ruby-env.sh spec/adapters/sqlite_snapshot_pager_spec.rb

require 'minitest/autorun'
require 'sequel'
require 'sequel/adapters/sqlite'
require 'json'
require 'tmpdir'
require 'fileutils'
require 'open3'

ROOT = File.expand_path('../..', __dir__)
RUBY_ENV = File.join(ROOT, '.feedback', 'ruby-env.sh')
SERVICE = File.join(ROOT, 'acceptance', 'w38', 'w38_service.rb')

BRIDGE_FUNCTIONAL = begin
  Sequel::SQLite::SnapshotBridge.new.functional?
rescue StandardError
  false
end

class SqliteSnapshotPagerSpec < Minitest::Test
  def setup
    @dir = Dir.mktmpdir('w38-pager-spec')
    @db_path = File.join(@dir, 'history.db')
    create_history_db(@db_path, 40)
  end

  def teardown
    FileUtils.remove_entry(@dir) if @dir && File.directory?(@dir)
  end

  def create_history_db(path, rows)
    db = Sequel.sqlite(path)
    db.run('PRAGMA journal_mode=WAL')
    db.create_table(:history) do
      primary_key :id
      String :biz_no, null: false, unique: true
      Integer :sort_key, null: false
      String :payload
    end
    db.run('CREATE INDEX idx_history_sort ON history(sort_key, id)')
    db.create_table(:update_audit) do
      Integer :peer
      Integer :biz_id
      Integer :round
      Integer :new_sort
    end
    db.create_table(:wal_marker) { Integer :x }
    rows.times do |i|
      id = i + 1
      db[:history].insert(id: id, biz_no: format('B%04d', id), sort_key: id * 10, payload: 'p')
    end
    db.disconnect
  end

  def pager(db, page_size: 5, **opts)
    Sequel::SQLite::SnapshotPager.new(
      db, dataset: db[:history], order: [:sort_key, :id],
      identity: :biz_no, page_size: page_size, **opts
    )
  end

  def cli(*args)
    out, status = Open3.capture2e('bash', RUBY_ENV, SERVICE, *args.map(&:to_s), chdir: ROOT)
    [out, status]
  end

  def spawn_cli(*args)
    log = File.join(@dir, "cli-#{Process.pid}-#{rand(1_000_000)}.log")
    io = File.open(log, 'w')
    pid = spawn('bash', RUBY_ENV, SERVICE, *args.map(&:to_s), chdir: ROOT, out: io, err: io)
    io.close
    [pid, log]
  end

  def last_json(out)
    line = out.lines.map(&:strip).reverse.find { |candidate| candidate.start_with?('{') }
    JSON.parse(line) if line
  end

  def read_jsonl(path)
    return [] unless File.file?(path)
    File.readlines(path).map { |line| JSON.parse(line) unless line.strip.empty? }.compact
  end

  def test_full_run_records_contiguous_progress_with_one_view_token
    skip 'functional SQLite snapshot bridge unavailable' unless BRIDGE_FUNCTIONAL
    db = Sequel.sqlite(@db_path)
    delivered = []
    result = pager(db, page_size: 8).run('spec-full') do |page|
      delivered.concat(page.rows)
    end
    assert_equal :complete, result.status
    assert_equal 40, delivered.size
    assert_equal 40, delivered.map { |row| row[:biz_no] }.uniq.size

    run = db[:sequel_w38_export_runs].where(run_id: 'spec-full').first
    assert_equal 'complete', run[:status]
    assert_equal 96, run[:token].length
    pages = db[:sequel_w38_export_pages].where(run_id: 'spec-full').order(:page_seq).all
    assert_equal (1..5).to_a, pages.map { |page| page[:page_seq] }
    assert pages.all? { |page| page[:token] == run[:token] }
    pages.each do |page|
      cursor = JSON.parse(page[:cursor_json])
      assert_equal 2, cursor.length
      assert_equal JSON.parse(page[:business_ids_json]).size, page[:row_count]
    end
    health = pager(db).health(run_id: 'spec-full')
    assert_equal :complete, health[:status]
    assert_equal 5, health[:pages_recorded]
    db.disconnect
  end

  def test_crash_then_independent_resume_matches_recorded_view
    skip 'functional SQLite snapshot bridge unavailable' unless BRIDGE_FUNCTIONAL
    sink = File.join(@dir, 'crash.jsonl')

    # The verification topology keeps one old reader pinned across the crash
    # and WAL cleanup (see acceptance/w38/accept.rb).
    pin_pid, pin_log = spawn_cli('pin', @db_path, 180)
    begin
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
      ready = false
      until Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        ready = File.exist?(pin_log) && File.read(pin_log).include?('"pinned"')
        break if ready
        sleep 0.1
      end
      assert ready, 'persistent pin reader became ready'
      sleep 0.3

      _out, crash_status = cli('run', @db_path, 'spec-cli-crash', 5, '2', sink)
      assert crash_status.signaled? && crash_status.termsig == Signal.list['KILL'],
             "crash worker should be SIGKILLed, got #{crash_status.inspect}"
      crash_pages = read_jsonl(sink)
      assert_equal 2, crash_pages.size
      assert_equal 10, crash_pages.flat_map { |page| page['rows'] }.size

      resume_out, resume_status = cli('resume', @db_path, 'spec-cli-crash', sink, 5)
      assert resume_status.exitstatus == 0, resume_out
      resume = last_json(resume_out)
      assert_equal 'continued', resume['status'], resume_out
      assert_equal 6, resume['pages_delivered']
      assert_equal 30, resume['rows_delivered']

      dump_out, _dump_status = cli('view_dump', @db_path, 'spec-cli-crash')
      expected = last_json(dump_out)['rows']
      delivered = read_jsonl(sink).sort_by { |page| page['page_seq'] }.flat_map { |page| page['rows'] }
      assert_equal 40, delivered.size
      assert_equal expected.map { |row| row['biz_no'] }, delivered.map { |row| row['biz_no'] }
      assert_equal expected.map { |row| [row['sort_key'], row['id']] },
                   delivered.map { |row| [row['sort_key'], row['id']] }
    ensure
      Process.kill('TERM', pin_pid) rescue nil
      Process.wait(pin_pid) rescue nil
    end
  end

  def test_destroyed_view_returns_view_expired_with_last_confirmed_position
    skip 'functional SQLite snapshot bridge unavailable' unless BRIDGE_FUNCTIONAL && Process.respond_to?(:fork)
    pid = fork do
      cdb = Sequel.sqlite(@db_path)
      cpager = pager(cdb, page_size: 4, crash_after_page: 1)
      cpager.run('spec-expire') { |_page| nil }
      cdb.disconnect
      exit!(0)
    end
    _pid, status = Process.wait2(pid)
    assert status.signaled? && status.termsig == Signal.list['KILL']

    db = Sequel.sqlite(@db_path)
    db.fetch('PRAGMA wal_checkpoint(TRUNCATE)').all
    db[:wal_marker].insert(x: 1)
    db.fetch('PRAGMA wal_checkpoint(TRUNCATE)').all

    result = pager(db, page_size: 4).resume('spec-expire') { |_page| raise 'must not deliver' }
    assert_equal :view_expired, result.status
    assert_equal 1, result.last_confirmed[:page_seq]
    assert_equal 4, result.last_confirmed[:business_ids].size
    assert_equal 'view_expired', db[:sequel_w38_export_runs].where(run_id: 'spec-expire').get(:status)
    assert_equal 1, db[:sequel_w38_export_pages].where(run_id: 'spec-expire').count
    db.disconnect
  end

  def test_dataset_snapshot_paged_each_streams_every_row
    skip 'functional SQLite snapshot bridge unavailable' unless BRIDGE_FUNCTIONAL
    db = Sequel.sqlite(@db_path)
    ids = []
    result = db[:history].snapshot_paged_each(order: [:sort_key, :id], identity: :biz_no,
                                             rows_per_fetch: 6, run_id: 'spec-dataset') do |row|
      ids << row[:biz_no]
    end
    assert_equal :complete, result.status
    assert_equal 40, ids.size
    assert_equal 40, ids.uniq.size
    db.disconnect
  end
end
