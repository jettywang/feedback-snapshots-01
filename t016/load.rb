# frozen_string_literal: true
# Three independent production clients continuously write business records plus
# Que archive jobs across an old/new PostgreSQL cutover. Crossing transactions
# start on the old library and hot-reload Que.connection_proc to the new library
# just before enqueue; half are committed and half rolled back.
#
# Peer 0 additionally reconciles every artifact by business key (never by the
# colliding numeric job id), drains the valid jobs through Que's run path and
# writes state/verdict.json.
require_relative 'harness'
require 'set'

include T016

PEER = Config.peer
PEERS = Config.peers
DURATION = Config.duration
CUT = Config.cutover_at
STATE = Config.state_dir
JOB_CLASS = 'T016::ArchiveJob'
CROSS_OFFSETS = [CUT - 3.0, CUT - 1.0, CUT + 0.5, CUT + 2.0, CUT + 5.0, CUT + 9.0].select { |o| o >= 0 && o < DURATION }

def now_ms
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def wait_for_all_peers
  (0...PEERS).each do |i|
    marker = File.join(STATE, "peer-ready-#{i}")
    deadline = now_ms + 60
    until File.file?(marker)
      raise 'peer barrier timeout' if now_ms > deadline
      sleep 0.05
    end
  end
end

Db.wait_for_ready
old_conn = Db.connect(Config.side('old'))
new_conn = Db.connect(Config.side('new'))
old_proc = ->(&block) { block.call(old_conn) }
new_proc = ->(&block) { block.call(new_conn) }
side_procs = { 'old' => old_proc, 'new' => new_proc }
# The transaction that straddles the cutover always starts on the old library
# through its own checkout frame, independently of the process-wide phase route.
old_tx_pool = Que::ConnectionPool.new(&old_proc)
Que.connection_proc = old_proc

File.write(File.join(STATE, "peer-ready-#{PEER}"), JSON.generate(pid: Process.pid, at: now_ms))
wait_for_all_peers
t0 = now_ms

samples = { 'old' => [], 'new' => [] }
errors = []
ledger_count = 0
cross_fired = 0
healthy_seq = 0
cross_seq = 0
current_phase = 'old'
Que.connection_proc = old_proc

def record(entry)
  T016::Report.append_ledger(PEER, entry)
end

loop do
  elapsed = now_ms - t0
  break if elapsed >= DURATION

  phase = elapsed < CUT ? 'old' : 'new'
  if phase != current_phase
    current_phase = phase
    Que.connection_proc = side_procs[phase]
  end

  next_offset = CROSS_OFFSETS[cross_fired]
  if next_offset && elapsed >= next_offset
    cross_fired += 1
    outcome = cross_fired.odd? ? 'rollback' : 'commit'
    cross_seq += 1
    biz = "X-P#{PEER}-#{cross_seq}-#{Process.pid}"
    t_start = now_ms
    begin
      # The business transaction is opened on the OLD library and held on the
      # old pool's connection for the whole crossing.
      old_tx_pool.checkout do |tx_conn|
        tx_conn.execute('BEGIN')
        tx_conn.execute(
          'INSERT INTO archive_requests (biz_id, side, outcome, kind, peer) VALUES ($1,$2,$3,$4,$5)',
          [biz, 'old', outcome, 'crossing', PEER],
        )
        # Cutover hot-reloads the process-wide Que connection target to the
        # independent NEW library just before the late enqueue.
        Que.connection_proc = new_proc
        job = T016::ArchiveJob.enqueue(biz, side: 'old', peer: PEER)
        routed_pid = Que.execute('SELECT pg_backend_pid() AS pid').first[:pid]
        record(biz: biz, kind: 'crossing', side: 'old', outcome: outcome, peer: PEER,
               job_id: job.que_attrs[:id], routed_pid: routed_pid,
               old_pid: old_conn.backend_pid, ms: (now_ms - t_start) * 1000.0)
        if outcome == 'rollback'
          tx_conn.execute('ROLLBACK')
        else
          tx_conn.execute('COMMIT')
        end
      end
    rescue => e
      errors << { biz: biz, error: "#{e.class}: #{e.message}" }
      record(biz: biz, kind: 'crossing', side: 'old', outcome: outcome, peer: PEER,
             error: "#{e.class}: #{e.message}", ms: (now_ms - t_start) * 1000.0)
      begin
        old_conn.async_exec('ROLLBACK')
      rescue PG::Error
        nil
      end
    ensure
      Que.connection_proc = side_procs[current_phase]
    end
    next
  end

  # Continuous healthy production write on the phase-authoritative library.
  healthy_seq += 1
  biz = "H-P#{PEER}-#{healthy_seq}"
  t_start = now_ms
  begin
    Que.transaction do
      Que.execute(
        'INSERT INTO archive_requests (biz_id, side, outcome, kind, peer) VALUES ($1,$2,$3,$4,$5)',
        [biz, phase, 'commit', 'healthy', PEER],
      )
      T016::ArchiveJob.enqueue(biz, side: phase, peer: PEER)
    end
    ms = (now_ms - t_start) * 1000.0
    samples[phase] << ms
    record(biz: biz, kind: 'healthy', side: phase, outcome: 'commit', peer: PEER, ms: ms)
    ledger_count += 1
  rescue => e
    errors << { biz: biz, error: "#{e.class}: #{e.message}" }
    record(biz: biz, kind: 'healthy', side: phase, outcome: 'commit', peer: PEER,
           error: "#{e.class}: #{e.message}", ms: (now_ms - t_start) * 1000.0)
  end

  sleep 0.003
end

report = {
  peer: PEER,
  pid: Process.pid,
  duration_s: (now_ms - t0).round(3),
  healthy: {
    old: { count: samples['old'].length, p50_ms: Db.percentile(samples['old'].sort, 50).round(3),
           p95_ms: Db.percentile(samples['old'].sort, 95).round(3), max_ms: samples['old'].max.to_f.round(3) },
    new: { count: samples['new'].length, p50_ms: Db.percentile(samples['new'].sort, 50).round(3),
           p95_ms: Db.percentile(samples['new'].sort, 95).round(3), max_ms: samples['new'].max.to_f.round(3) },
  },
  crossings_fired: cross_fired,
  errors: errors.first(20),
  error_count: errors.length,
}
T016::Report.write_json_atomic(File.join(STATE, "peer-#{PEER}.json"), report)
puts "PEER_REPORT #{JSON.generate(report)}"

exit 0 unless PEER == 0

# --- Peer 0: wait for every client report, then reconcile globally ----------
(1...PEERS).each do |i|
  path = File.join(STATE, "peer-#{i}.json")
  deadline = now_ms + 60
  sleep 0.1 until File.file?(path) || now_ms > deadline
  raise "missing peer report #{i}" unless File.file?(path)
end

peer_reports = (0...PEERS).map { |i| JSON.parse(File.read(File.join(STATE, "peer-#{i}.json"))) }
ledger = T016::Report.read_ledgers

old_jobs_raw = old_conn.async_exec("SELECT id, args->>0 AS biz FROM que_jobs WHERE job_class=$1", [JOB_CLASS]).to_a
new_jobs_raw = new_conn.async_exec("SELECT id, args->>0 AS biz FROM que_jobs WHERE job_class=$1", [JOB_CLASS]).to_a
old_biz_rows = old_conn.async_exec('SELECT biz_id, side, outcome, kind FROM archive_requests').to_a
new_biz_rows = new_conn.async_exec('SELECT biz_id, side, outcome, kind FROM archive_requests').to_a

jobs_by_side = { 'old' => old_jobs_raw, 'new' => new_jobs_raw }
biz_by_side = {
  'old' => old_biz_rows.to_h { |r| [r['biz_id'], r] },
  'new' => new_biz_rows.to_h { |r| [r['biz_id'], r] },
}
jobs_by_biz = {
  'old' => old_jobs_raw.group_by { |j| j['biz'] },
  'new' => new_jobs_raw.group_by { |j| j['biz'] },
}

violations = []
committed = ledger.select { |e| e['outcome'] == 'commit' && !e['error'] }
rolled_back = ledger.select { |e| e['outcome'] == 'rollback' && !e['error'] }
errored = ledger.select { |e| e['error'] }

errored.each { |e| violations << "client_error #{e['biz']}: #{e['error']}" }

committed.each do |e|
  side = e['side']
  other = side == 'old' ? 'new' : 'old'
  unless biz_by_side[side]&.key?(e['biz'])
    violations << "committed_biz_missing_on_#{side}: #{e['biz']}"
  end
  rows = jobs_by_biz[side][e['biz']] || []
  if rows.length != 1
    violations << "expected_exactly_one_job_on_#{side} for #{e['biz']}, got #{rows.length}"
  end
  if (jobs_by_biz[other][e['biz']] || []).any?
    violations << "job_leaked_on_#{other} for committed #{e['biz']}"
  end
end

rolled_back.each do |e|
  %w[old new].each do |side|
    if biz_by_side[side]&.key?(e['biz'])
      violations << "rolled_back_biz_persisted_on_#{side}: #{e['biz']}"
    end
    if (jobs_by_biz[side][e['biz']] || []).any?
      violations << "rolled_back_left_job_on_#{side}: #{e['biz']}"
    end
  end
end

# Every persisted job must belong to a committed ledger entry on the same side.
commit_key_set = committed.map { |e| "#{e['side']}:#{e['biz']}" }.to_set
%w[old new].each do |side|
  jobs_by_side[side].each do |j|
    key = "#{side}:#{j['biz']}"
    unless commit_key_set.include?(key)
      violations << "unaccounted_job_on_#{side}: id=#{j['id']} biz=#{j['biz']}"
    end
  end
end

# Numeric ids collide independently across the two libraries; correlation is by
# business key, never by id. Record the collision evidence.
old_ids = old_jobs_raw.map { |j| j['id'].to_i }
new_ids = new_jobs_raw.map { |j| j['id'].to_i }
id_collisions = old_ids & new_ids
colliding_biz = id_collisions.map do |id|
  oj = old_jobs_raw.find { |j| j['id'].to_i == id }
  nj = new_jobs_raw.find { |j| j['id'].to_i == id }
  { id: id, old_biz: oj&.[]('biz'), new_biz: nj&.[]('biz'), same_biz: oj&.[]('biz') == nj&.[]('biz') }
end
if colliding_biz.any? { |c| c[:same_biz] }
  violations << 'cross_library_same_id_bound_to_same_biz'
end

# Drain every valid job through Que's real run path on its own library and
# reconcile archive side effects.
drain_errors = []
%w[old new].each do |side|
  conn = side == 'old' ? old_conn : new_conn
  proc = side_procs[side]
  Que.connection_proc = proc
  jobs_by_biz[side].keys.each do |biz|
    row = Que.execute(
      "SELECT * FROM que_jobs WHERE job_class=$1 AND args->>0=$2", [JOB_CLASS, biz],
    ).first
    next unless row
    begin
      T016::ArchiveJob.new(row)._run(reraise_errors: true)
    rescue => e
      drain_errors << "#{side}:#{biz}: #{e.class}: #{e.message}"
    end
  end
end
drain_errors.each { |e| violations << "drain_error #{e}" }

old_runs = old_conn.async_exec('SELECT biz_id FROM archive_runs').to_a.map { |r| r['biz_id'] }
new_runs = new_conn.async_exec('SELECT biz_id FROM archive_runs').to_a.map { |r| r['biz_id'] }
run_sets = { 'old' => old_runs.to_set, 'new' => new_runs.to_set }
committed.each do |e|
  unless run_sets[e['side']].include?(e['biz'])
    violations << "archive_run_missing_on_#{e['side']}: #{e['biz']}"
  end
  other = e['side'] == 'old' ? 'new' : 'old'
  if run_sets[other].include?(e['biz'])
    violations << "archive_run_on_wrong_side_#{other}: #{e['biz']}"
  end
end
rolled_back.each do |e|
  violations << "archive_run_for_rolled_back_on_old: #{e['biz']}" if run_sets['old'].include?(e['biz'])
  violations << "archive_run_for_rolled_back_on_new: #{e['biz']}" if run_sets['new'].include?(e['biz'])
end

lat = peer_reports.map { |r| r['healthy'] }
p95_old = T016::Db.percentile(ledger.select { |e| e['kind'] == 'healthy' && e['side'] == 'old' && e['ms'] }.map { |e| e['ms'] }.sort, 95)
p95_new = T016::Db.percentile(ledger.select { |e| e['kind'] == 'healthy' && e['side'] == 'new' && e['ms'] }.map { |e| e['ms'] }.sort, 95)
p95_delta = (p95_new - p95_old).round(3)

verdict = {
  ok: violations.empty?,
  violations: violations.first(50),
  totals: {
    ledger_entries: ledger.length,
    committed: committed.length,
    rolled_back: rolled_back.length,
    client_errors: errored.length,
    jobs_old: old_jobs_raw.length,
    jobs_new: new_jobs_raw.length,
    runs_old: old_runs.length,
    runs_new: new_runs.length,
    id_collisions: id_collisions.length,
    colliding_ids_sample: colliding_biz.first(5),
    drain_errors: drain_errors.length,
  },
  latency_ms: { p95_old_phase: p95_old.round(3), p95_new_phase: p95_new.round(3), p95_delta: p95_delta },
  peer_reports: lat,
}
T016::Report.write_json_atomic(File.join(STATE, 'verdict.json'), verdict)
puts "T016_VERDICT #{JSON.generate(verdict)}"
exit(verdict[:ok] ? 0 : 2)
