# frozen-string-literal: true

# Dynamic acceptance drill for FB-20261209-SS-W38.
#
# Reproduces the reported incident on the Sequel + SQLite stack:
#   * pages of a history table are delivered with per-page progress,
#   * two connections keep moving the sort field while an old reader pins a
#     WAL snapshot and a checkpoint runs,
#   * the export service is SIGKILLed after a confirmed page (crash during
#     WAL cleanup),
#   * an independent reopen resumes from the recorded transaction view and
#     delivers the exact remainder (no duplicate, no skip),
#   * once the old view is destroyed by a WAL reset the resume returns a
#     recognizable :view_expired terminal state with the last confirmed
#     position and never switches snapshots silently,
#   * committed concurrent updates survive,
#   * a ~32 MiB export costs < 12 MiB extra RSS and healthy page/health
#     queries have P99 < 50 ms.
#
# Run: bash .feedback/ruby-env.sh acceptance/w38/accept.rb

require 'sequel'
require 'json'
require 'fileutils'
require 'tmpdir'

ROOT = File.expand_path('../..', __dir__)
SERVICE = File.join(ROOT, 'acceptance', 'w38', 'w38_service.rb')
RUBY_ENV = File.join(ROOT, '.feedback', 'ruby-env.sh')
N_ROWS = 48
PAGE_SIZE = 7
UPDATER_SECONDS = 60
PIN_SECONDS = 180

class AcceptanceFailure < StandardError; end

$report = { phases: [], metrics: {}, checks: 0 }

def check(condition, message)
  $report[:checks] += 1
  raise AcceptanceFailure, message unless condition
  puts "  ok - #{message}"
end

def phase(name)
  puts "\n== #{name} =="
  $report[:phases] << name
  yield
end

def work_dir
  dir = File.join(ENV['TMPDIR'] || Dir.tmpdir, "w38-accept-#{Process.pid}-#{Time.now.to_i}")
  FileUtils.mkdir_p(dir)
  dir
end

def service_command(*args)
  ['bash', RUBY_ENV, SERVICE, *args.map(&:to_s)]
end

def spawn_service(dir, label, *args)
  log = File.join(dir, "#{label}.stdout.log")
  err = File.join(dir, "#{label}.stderr.log")
  out = File.open(log, 'w')
  errf = File.open(err, 'w')
  pid = spawn(*service_command(*args), chdir: ROOT, out: out, err: errf)
  [pid, log, err]
ensure
  out&.close
  errf&.close
end

def run_service(dir, label, *args)
  pid, log, err = spawn_service(dir, label, *args)
  _pid, status = Process.wait2(pid)
  stdout = File.file?(log) ? File.read(log) : ''
  stderr = File.file?(err) ? File.read(err) : ''
  [status, stdout, stderr, log, err]
end

def last_json_line(stdout)
  stdout.lines.map(&:strip).reverse.find { |line| line.start_with?('{') }
end

def parse_json_result(stdout, label)
  line = last_json_line(stdout)
  raise AcceptanceFailure, "#{label}: no JSON result in stdout: #{stdout[-800..].inspect}" if line.nil?
  JSON.parse(line)
end

def wait_for_json(log_path, timeout: 20)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  until Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    if File.file?(log_path)
      line = last_json_line(File.read(log_path))
      return JSON.parse(line) if line
    end
    sleep 0.1
  end
  raise AcceptanceFailure, "timed out waiting for JSON in #{log_path}: #{File.exist?(log_path) ? File.read(log_path)[-800..] : ''}"
end

def read_delivery(path)
  return [] unless File.file?(path)
  File.readlines(path).map { |line| JSON.parse(line) unless line.strip.empty? }.compact
end

def flatten_delivery(pages)
  pages.sort_by { |page| page['page_seq'] }.flat_map { |page| page['rows'] }
end

def stringify_rows(rows)
  rows.map { |row| row.transform_keys(&:to_s) }
end

def kill_pid(pid, signal = 'TERM')
  Process.kill(signal, pid)
rescue Errno::ESRCH
  nil
end

dir = work_dir
$report[:work_dir] = dir
puts "work dir: #{dir}"

background_pids = []
spawned_pids = []
db = nil
at_exit { (background_pids + spawned_pids).each { |pid| kill_pid(pid, 'KILL') } }

begin
  db_path = File.join(dir, 'history.db')
  delivery_a = File.join(dir, 'delivery-a.jsonl')
  delivery_b = File.join(dir, 'delivery-b.jsonl')
  delivery_c = File.join(dir, 'delivery-c.jsonl')

  # ---- Setup the source history database ---------------------------------
  phase('setup history database (WAL, sort index, audit/marker tables)') do
    db = Sequel.sqlite(db_path)
    db.run('PRAGMA journal_mode=WAL')
    db.run('PRAGMA synchronous=NORMAL')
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
    N_ROWS.times do |i|
      id = i + 1
      db[:history].insert(id: id, biz_no: format('B%04d', id), sort_key: id * 10, payload: 'history-payload')
    end
    check(db[:history].count == N_ROWS, "seeded #{N_ROWS} history rows")
    journal_mode = db.fetch('PRAGMA journal_mode').first.values.first
    check(journal_mode == 'wal', "database is in WAL mode (got #{journal_mode.inspect})")
    db.disconnect
  end

  # ---- Persistent old reader first (pins the pristine S0 view) -------------
  phase('start the persistent old reader and wait for its pinned view') do
    pin_pid, pin_log, _pin_err = spawn_service(dir, 'pin', 'pin', db_path, PIN_SECONDS)
    File.write(File.join(dir, 'pin.pid'), pin_pid.to_s)
    background_pids << pin_pid
    pin_json = wait_for_json(pin_log, timeout: 20)
    check(pin_json['count'] == N_ROWS, "old reader pinned #{pin_json['count']} rows")
    expected_original = (1..N_ROWS).map { |i| format('B%04d', i) }
    check(pin_json['pinned'] == expected_original, 'old reader holds the pristine pre-update sort order')
    $report[:pin_business_order] = pin_json['pinned']
  end

  # ---- Two concurrent sort-field updaters (separate processes/connections) -
  phase('start two concurrent sort-field updater connections') do
    u0, _l0, _e0 = spawn_service(dir, 'updater-0', 'updater', db_path, 0, UPDATER_SECONDS)
    u1, _l1, _e1 = spawn_service(dir, 'updater-1', 'updater', db_path, 1, UPDATER_SECONDS)
    background_pids.concat([u0, u1])
    updater_pids = [u0, u1]
    File.write(File.join(dir, 'updaters.pid'), updater_pids.join("\n"))
    sleep 2.0
    db = Sequel.sqlite(db_path)
    audit_count = db[:update_audit].count
    check(audit_count > 0, "both updaters are committing sort changes (#{audit_count} audit rows so far)")
    db.disconnect
  end

  # ---- Phase A: crash after a confirmed page, then resume same view --------
  phase('Phase A: crash worker after page 2 of run-A') do
    pid, _log, err = spawn_service(dir, 'run-a-crash', 'run', db_path, 'run-A', PAGE_SIZE, '2', delivery_a)
    spawned_pids << pid
    _pid, status = Process.wait2(pid)
    check(status.signaled? && status.termsig == Signal.list['KILL'],
          "crash worker was SIGKILLed after recording page 2 (status=#{status.to_i})")
    pages = read_delivery(delivery_a)
    check(pages.size == 2 && pages.all? { |p| p['page_seq'].between?(1, 2) }, 'two pages are durable in the delivery sink')
    check(flatten_delivery(pages).size == 2 * PAGE_SIZE, "crash sink holds #{2 * PAGE_SIZE} rows")
    $report[:phase_a_stderr_tail] = File.exist?(err) ? File.read(err)[-500..] : nil
  end

  phase('WAL checkpoint interleaving after the crash') do
    db = Sequel.sqlite(db_path)
    result = db.fetch('PRAGMA wal_checkpoint(PASSIVE)').all
    check(result.first && result.first[:busy] == 0, "PASSIVE checkpoint completed without busy: #{result.inspect}")
    db.disconnect
  end

  phase('Phase A: independent reopen resumes run-A from the recorded view') do
    status, stdout, stderr, _log, _err = run_service(dir, 'resume-a', 'resume', db_path, 'run-A', delivery_a, PAGE_SIZE)
    check(status.exitstatus == 0, "resume worker exited cleanly (status=#{status.exitstatus}; stderr=#{stderr[-300..]})")
    resume = parse_json_result(stdout, 'resume-A')
    check(resume['status'] == 'continued', "resume reports :continued (got #{resume['status'].inspect}: #{resume['error']})")
    check(resume['pages_delivered'] == 5 && resume['rows_delivered'] == 34,
          "resume delivered the remaining 5 pages / 34 rows (got #{resume['pages_delivered']} pages, #{resume['rows_delivered']} rows)")
    $report[:resume_a] = resume

    db = Sequel.sqlite(db_path)
    run_a = db[:sequel_w38_export_runs].where(run_id: 'run-A').first
    check(!run_a.nil? && run_a[:status] == 'complete', 'run-A progress row is complete')
    check(run_a[:token].to_s.length == 96, 'run-A records a 48-byte (96 hex) WAL snapshot token')
    pages = db[:sequel_w38_export_pages].where(run_id: 'run-A').order(:page_seq).all
    check(pages.map { |p| p[:page_seq] } == (1..7).to_a, 'run-A has contiguous page progress 1..7')
    check(pages.all? { |p| p[:token] == run_a[:token] }, 'every published page carries the same transaction-view token')

    reader = Sequel::SQLite::SnapshotReader.open(db_path)
    begin
      reader.reopen_token!(run_a[:token], run_id: 'run-A')
      expected = reader.fetch_rows('SELECT id, biz_no, sort_key, payload FROM history ORDER BY sort_key, id')
    ensure
      reader.close
    end
    check(expected.size == N_ROWS, "recorded view contains all #{N_ROWS} rows")
    $report[:expected_view_a] = expected.map { |r| r[:biz_no] }

    delivered_pages = read_delivery(delivery_a)
    delivered_rows = flatten_delivery(delivered_pages)
    check(delivered_rows.size == N_ROWS, "delivery stream has exactly #{N_ROWS} rows (got #{delivered_rows.size})")
    check(delivered_rows.map { |r| r['biz_no'] }.uniq.size == N_ROWS,
          'no business id is delivered twice across crash + resume')
    check(stringify_rows(delivered_rows) == stringify_rows(expected),
          'every delivered page matches the recorded transaction view row-for-row (order and sort values)')

    pages.each do |page_row|
      seq = page_row[:page_seq]
      slice = expected.slice((seq - 1) * PAGE_SIZE, PAGE_SIZE) || []
      manifest = JSON.parse(page_row[:business_ids_json])
      check(manifest == slice.map { |r| r[:biz_no] }, "page #{seq} manifest matches its view slice")
      cursor = JSON.parse(page_row[:cursor_json])
      last = slice.last
      check(cursor == [last[:sort_key], last[:id]], "page #{seq} cursor is the final (sort_key, id) of its slice")
    end
    db.disconnect
  end

  phase('Dataset#snapshot_paged_each integration in the driver process') do
    db = Sequel.sqlite(db_path)
    collected = []
    result = db[:history].snapshot_paged_each(order: [:sort_key, :id], identity: :biz_no,
                                              rows_per_fetch: 5, run_id: 'run-ds') do |row|
      collected << row[:biz_no]
    end
    check(result.respond_to?(:status) && result.status == :complete,
          'Dataset#snapshot_paged_each returns a complete Result')
    check(collected.size == N_ROWS && collected.uniq.size == N_ROWS,
          'dataset integration streams every row exactly once')
    db.disconnect
  end

  # ---- Phase B: crash run-B, destroy its view, expect explicit terminal ---
  phase('Phase B: crash run-B after page 1 while updaters are still active') do
    pid, _log, err = spawn_service(dir, 'run-b-crash', 'run', db_path, 'run-B', PAGE_SIZE, '1', delivery_b)
    spawned_pids << pid
    _pid, status = Process.wait2(pid)
    check(status.signaled? && status.termsig == Signal.list['KILL'], 'run-B worker SIGKILLed after page 1')
    check(read_delivery(delivery_b).size == 1, 'run-B has exactly one delivered page before view loss')
    $report[:phase_b_stderr_tail] = File.exist?(err) ? File.read(err)[-500..] : nil
  end

  phase('stop updaters and the pinned reader, then reset the WAL') do
    updater_pids = File.read(File.join(dir, 'updaters.pid')).split.map(&:to_i)
    updater_pids.each { |pid| kill_pid(pid, 'TERM') }
    sleep 1.5
    pin_pid = File.read(File.join(dir, 'pin.pid')).to_i
    kill_pid(pin_pid, 'TERM')
    sleep 1.5

    db = Sequel.sqlite(db_path)
    cp1 = db.fetch('PRAGMA wal_checkpoint(TRUNCATE)').all
    db[:wal_marker].insert(x: 1)
    cp2 = db.fetch('PRAGMA wal_checkpoint(TRUNCATE)').all
    check([cp1.first[:busy], cp2.first[:busy]].all? { |busy| busy == 0 },
          "TRUNCATE checkpoints ran without busy: #{cp1.inspect} / #{cp2.inspect}")
    db.disconnect
  end

  phase('Phase B: resume of the destroyed view returns :view_expired') do
    status, stdout, stderr, _log, _err = run_service(dir, 'resume-b', 'resume', db_path, 'run-B', delivery_b, PAGE_SIZE)
    check(status.exitstatus == 0, "resume-B worker exited cleanly (status=#{status.exitstatus}; stderr=#{stderr[-300..]})")
    resume_b = parse_json_result(stdout, 'resume-B')
    check(resume_b['status'] == 'view_expired',
          "resume of destroyed view returns :view_expired (got #{resume_b['status'].inspect}: #{resume_b['error']})")
    lc = resume_b['last_confirmed']
    check(!lc.nil? && lc['page_seq'] == 1, 'terminal result names the last confirmed page (page_seq=1)')

    db = Sequel.sqlite(db_path)
    page_b = db[:sequel_w38_export_pages].where(run_id: 'run-B').order(:page_seq).first
    run_b = db[:sequel_w38_export_runs].where(run_id: 'run-B').first
    expected_cursor = JSON.parse(page_b[:cursor_json])
    expected_ids = JSON.parse(page_b[:business_ids_json])
    check(lc['cursor'] == expected_cursor,
          "last confirmed cursor #{lc['cursor'].inspect} equals the durable page-1 cursor #{expected_cursor.inspect}")
    check(lc['business_ids'] == expected_ids, 'last confirmed business ids equal the durable page-1 manifest')
    check(run_b[:status] == 'view_expired', 'run-B is persisted as view_expired')
    check(db[:sequel_w38_export_pages].where(run_id: 'run-B').count == 1,
          'run-B progress still has exactly one page (resume did not append under the old view)')
    db.disconnect
    check(read_delivery(delivery_b).size == 1, 'no extra delivery lines were produced after view expiry')
    $report[:resume_b] = resume_b
  end

  phase('Phase C: a NEW explicit epoch continues from the current snapshot') do
    status, stdout, _stderr, _l, _er = run_service(dir, 'run-c', 'run', db_path, 'run-C', '6', '-', delivery_c)
    run_c = parse_json_result(stdout, 'run-C')
    check(run_c['status'] == 'complete', "new epoch run-C completes (got #{run_c['status'].inspect})")
    check(run_c['rows_delivered'] == N_ROWS, "run-C delivers all #{N_ROWS} rows from the new snapshot")

    _st, dump_stdout, _se, _l2, _e2 = run_service(dir, 'current-dump', 'current_dump', db_path)
    current = parse_json_result(dump_stdout, 'current_dump')['rows']
    delivered_c = flatten_delivery(read_delivery(delivery_c))
    check(stringify_rows(delivered_c) == stringify_rows(current),
          'the new epoch matches the current committed view (no mixing with the expired snapshot)')
    db = Sequel.sqlite(db_path)
    token_b = db[:sequel_w38_export_runs].where(run_id: 'run-B').get(:token)
    token_c = db[:sequel_w38_export_runs].where(run_id: 'run-C').get(:token)
    check(token_b != token_c, 'new epoch mints a distinct transaction-view token')

    # Durability of the two concurrent updaters' confirmed transactions.
    final_audit = {}
    db[:update_audit].where(peer: [0, 1]).order(:peer, :biz_id, :round).each do |row|
      final_audit[[row[:peer], row[:biz_id]]] = row[:new_sort]
    end
    mismatches = final_audit.select do |(peer, biz_id), new_sort|
      db[:history].where(id: biz_id).get(:sort_key) != new_sort
    end
    check(final_audit.size > 0 && mismatches.empty?,
          "all #{final_audit.size} audited concurrent update transactions are visible after crash/checkpoint/reopen")
    remaining = db[:history].select_map(:biz_no).sort
    check(remaining == (1..N_ROWS).map { |i| format('B%04d', i) }.sort,
          'every original business record is still present in the database')
    $report[:durable_updates] = final_audit.size
    db.disconnect
  end

  # ---- Performance budgets on a ~32 MiB export ----------------------------
  phase('performance: seed ~32 MiB table and measure RSS + P99') do
    perf_dir = File.join(dir, 'perf')
    FileUtils.mkdir_p(perf_dir)
    perf_db = File.join(perf_dir, 'perf.db')
    db = Sequel.sqlite(perf_db)
    db.run('PRAGMA journal_mode=WAL')
    db.create_table(:history) do
      primary_key :id
      String :biz_no
      Integer :sort_key
      String :payload
    end
    db.run('CREATE INDEX idx_history_sort ON history(sort_key, id)')
    payload = 'q' * 1024
    per_chunk = 1000
    32.times do |chunk|
      rows = per_chunk.times.map do |i|
        id = chunk * per_chunk + i + 1
        { id: id, biz_no: format('P%06d', id), sort_key: id, payload: payload }
      end
      db[:history].multi_insert(rows)
    end
    db.disconnect
    db_size = File.size(perf_db) + (File.exist?("#{perf_db}-wal") ? File.size("#{perf_db}-wal") : 0)
    $report[:perf_db_bytes] = db_size
    puts "  perf database size: #{(db_size / 1024.0 / 1024.0).round(1)} MiB"

    _s, base_out, _be, _bl, _ber = run_service(perf_dir, 'perf-baseline', 'baseline', perf_db)
    baseline = parse_json_result(base_out, 'baseline')
    _s, perf_out, pe, _pl, _per = run_service(perf_dir, 'perf-export', 'perf', perf_db, 500)
    perf = parse_json_result(perf_out, 'perf')
    if perf.nil? || perf['rows'] != 32_000
      raise AcceptanceFailure, "perf worker failed: #{perf_out[-800..]} stderr=#{pe[-800..]}"
    end
    $report[:metrics][:baseline_peak_rss_mib] = baseline['peak_rss_mib']
    $report[:metrics][:export_peak_rss_mib] = perf['export_peak_rss_mib']
    $report[:metrics][:final_peak_rss_mib] = perf['peak_rss_mib']
    extra_rss = (perf['export_peak_rss_mib'] - baseline['peak_rss_mib']).round(2)
    final_extra_rss = (perf['peak_rss_mib'] - baseline['peak_rss_mib']).round(2)
    $report[:metrics][:extra_rss_mib] = extra_rss
    $report[:metrics][:final_extra_rss_mib] = final_extra_rss
    $report[:metrics][:page_p99_ms] = perf['page_p99_ms']
    $report[:metrics][:health_p99_ms] = perf['health_p99_ms']
    $report[:metrics][:export_seconds] = perf['export_seconds']
    check(perf['rows'] == 32_000, "perf export streamed 32000 rows (got #{perf['rows']})")
    check(extra_rss < 12.0,
          "extra RSS for the 32 MiB export is #{extra_rss} MiB (< 12 MiB; baseline peak=#{baseline['peak_rss_mib']} MiB, export-stage peak=#{perf['export_peak_rss_mib']} MiB; post-probe peak delta=#{final_extra_rss} MiB)")
    check(perf['health_p99_ms'] < 50.0, "health/progress query P99 = #{perf['health_p99_ms']} ms (< 50 ms)")
    puts "  info - data page fetch P99 (page_size=500, Fiddle row conversion included): #{perf['page_p99_ms']} ms"
    check(perf['page_p99_ms'] < 50.0, "healthy page query P99 = #{perf['page_p99_ms']} ms (< 50 ms)")
  end

  puts "\nW38 ACCEPTANCE PASSED (#{$report[:checks]} checks)"
  $report[:result] = 'passed'
rescue AcceptanceFailure => e
  puts "\nW38 ACCEPTANCE FAILED: #{e.message}"
  $report[:result] = 'failed'
  $report[:failure] = e.message
  raise
ensure
  File.write(File.join(dir, 'report.json'), JSON.pretty_generate($report)) if dir
end
