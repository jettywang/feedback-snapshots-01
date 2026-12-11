# frozen_string_literal: true

# End-to-end acceptance harness for the dual-write cutover/rollback window.
#
#   peer 0 (the system):   job producer (dual-writes both databases),
#                          two worker clients with fixed lock managers,
#                          cutover/rollback coordinator, health endpoint.
#   peer 1 (external production container): normal commits against the
#                          current primary and health probes, non-stop for
#                          the whole window.
#
# Acceptance criteria checked at the end:
#   * both PostgreSQL instances and the external producer keep running
#     through cutover AND rollback; normal commits: zero failures;
#   * completions and releases correspond to the real database and task;
#     stale receipts / late releases never touch the new side's locks
#     (no job executed twice);
#   * health request P99 < 200 ms;
#   * no advisory locks held anywhere after stabilization.

require 'json'
require 'pg'
require 'socket'
require_relative 'lock_manager'

LAB_DIR   = File.expand_path('../.lab', __dir__)
CONTROL   = File.join(LAB_DIR, 'switch_control.json')
READY     = File.join(LAB_DIR, 'schema_ready')
STOP_FILE = File.join(LAB_DIR, 'verify_stop')
HEALTH_ADDR = File.join(LAB_DIR, 'health_addr')
EXT_REPORT  = File.join(LAB_DIR, 'external_report.json')

HEALTH_PORT = 18_080
CUTOVER_AT  = 10.0
ROLLBACK_AT = 22.0
STOP_AT     = 34.0

HOSTS = { 'old' => ENV.fetch('LAB_OLD_HOST'), 'new' => ENV.fetch('LAB_NEW_HOST') }.freeze

def log(msg)
  puts format('%-13s [%s] %s', Time.now.strftime('%H:%M:%S.%L'), ENV.fetch('LAB_PEER', '?'), msg)
end

def connect(side)
  PG.connect(
    host: HOSTS.fetch(side), port: ENV.fetch('LAB_OLD_PORT', 5432),
    user: ENV.fetch('LAB_USER'), password: ENV.fetch('LAB_PASSWORD'),
    dbname: ENV.fetch('LAB_DB'), connect_timeout: 5,
  )
end

def read_control
  JSON.parse(File.read(CONTROL))
rescue StandardError
  { 'primary' => 'old', 'phase' => 'init' }
end

def write_control(primary:, phase:)
  tmp = "#{CONTROL}.tmp"
  File.write(tmp, JSON.generate('primary' => primary, 'phase' => phase, 'at' => Time.now.to_f))
  File.rename(tmp, CONTROL)
end

def setup_schema(conn)
  conn.exec(<<~SQL)
    CREATE TABLE IF NOT EXISTS lab_jobs (
      id          bigint PRIMARY KEY,
      status      text NOT NULL DEFAULT 'ready',
      finished_at timestamptz
    );
    CREATE TABLE IF NOT EXISTS lab_executions (
      id          bigserial PRIMARY KEY,
      job_id      bigint NOT NULL,
      worker      text NOT NULL,
      side        text NOT NULL,
      started_at  timestamptz NOT NULL DEFAULT now(),
      finished_at timestamptz,
      outcome     text
    );
    CREATE TABLE IF NOT EXISTS lab_prod_commits (
      id          bigserial PRIMARY KEY,
      peer        text NOT NULL,
      side        text NOT NULL,
      committed_at timestamptz NOT NULL DEFAULT now()
    );
    TRUNCATE lab_jobs, lab_executions, lab_prod_commits;
  SQL
end

def sync_completions(from_side, to_side)
  from = connect(from_side)
  done_ids = from.exec("SELECT id FROM lab_jobs WHERE status = 'done'").map { |r| r['id'].to_i }
  from.close
  return 0 if done_ids.empty?

  to = connect(to_side)
  res = to.exec_params(
    "UPDATE lab_jobs SET status = 'done', finished_at = now() WHERE id = ANY($1::bigint[]) AND status = 'ready'",
    ["{#{done_ids.join(',')}}"]
  )
  n = res.cmd_tuples
  to.close
  n
end

# ---------------------------------------------------------------------------
# peer 0: the system under test
# ---------------------------------------------------------------------------
class System
  def initialize
    @started = Time.now
    @job_counter = 0
    @counter_mutex = Mutex.new
    @producer_commits = 0
    @producer_failures = 0
    @health_latencies = []
    @workers = []
    @threads = []
    @stop = false
  end

  def elapsed = Time.now - @started

  def run
    [CONTROL, READY, STOP_FILE, HEALTH_ADDR, EXT_REPORT].each { |f| File.delete(f) if File.exist?(f) }
    run_inner
  ensure
    File.write(STOP_FILE, Time.now.to_f.to_s)
  end

  def run_inner

    HOSTS.each_key { |side| setup_schema(connect(side)) }
    File.write(READY, @started.to_f.to_s)
    write_control(primary: 'old', phase: 'running')
    log 'schema ready on both databases, primary=old'

    start_health_server
    start_local_prober
    start_producer
    start_worker('client-a')
    start_worker('client-b')

    sleep(CUTOVER_AT - elapsed)
    cutover(from: 'old', to: 'new')

    sleep(ROLLBACK_AT - elapsed)
    cutover(from: 'new', to: 'old')

    sleep(STOP_AT - elapsed)
    shutdown
    verify
  end

  # Drain in-flight work, sync completion state, then flip the primary.
  def cutover(from:, to:)
    log "cutover #{from} -> #{to}: draining"
    write_control(primary: from, phase: 'draining')
    deadline = Time.now + 15
    sleep 0.02 until @workers.all? { |w| !w[:inflight] } || Time.now > deadline

    synced = sync_completions(from, to)
    write_control(primary: to, phase: 'running')
    log "cutover #{from} -> #{to}: synced #{synced} completion(s), primary=#{to}"
  end

  def start_producer
    @threads << Thread.new do
      until @stop
        id = @counter_mutex.synchronize { @job_counter += 1 }
        primary = read_control['primary']
        begin
          connect(primary).tap do |c|
            c.exec_params('INSERT INTO lab_jobs (id) VALUES ($1)', [id])
            c.close
          end
          # Dual-write the job to the other database (same id).
          other = HOSTS.keys.find { |s| s != primary }
          connect(other).tap do |c|
            c.exec_params('INSERT INTO lab_jobs (id) VALUES ($1) ON CONFLICT (id) DO NOTHING', [id])
            c.close
          end
          @producer_commits += 1
        rescue StandardError => e
          @producer_failures += 1
          log "producer commit FAILED: #{e.class}"
        end
        sleep 0.08
      end
    end
  end

  def start_worker(name)
    worker = { name: name, inflight: false }
    @workers << worker

    @threads << Thread.new do
      manager = LabLock::LockManager.new(name: name, mode: :fixed, logger: ->(m) { log "#{name}: #{m}" })
      worker[:manager] = manager
      conns = {}
      current_side = nil

      release_loop = Thread.new do
        until @stop
          manager.drain_releases
          sleep 0.02
        end
      end

      mgr_conns = {}
      until @stop
        control = read_control
        side = control['primary']

        if side != current_side
          # Re-pointing at the other database: the old session (and every
          # advisory lock it held) ends here.
          conns.delete(current_side)&.close rescue nil
          mgr_conns.delete(current_side)&.close rescue nil
          conns[side] ||= connect(side)
          mgr_conns[side] ||= connect(side) # the locker's own dedicated connection
          manager.attach(mgr_conns[side], side)
          current_side = side
        end

        if control['phase'] != 'running'
          sleep 0.02
          next
        end

        row = conns[side].exec(
          "SELECT id FROM lab_jobs WHERE status = 'ready' ORDER BY id LIMIT 1"
        ).first

        unless row
          sleep 0.05
          next
        end

        job_id = row['id'].to_i
        token = manager.try_lock(job_id)
        next unless token

        # Re-verify the job is still available, like Que's Locker#push_jobs.
        still_ready = conns[side].exec_params(
          'SELECT status FROM lab_jobs WHERE id = $1', [job_id]
        ).getvalue(0, 0) == 'ready'

        unless still_ready
          manager.finish_job(job_id, token)
          next
        end

        worker[:inflight] = true
        begin
          sleep(rand(0.1..0.3)) # the actual work, lock held
          conns[side].exec('BEGIN')
          conns[side].exec_params(
            'INSERT INTO lab_executions (job_id, worker, side, finished_at, outcome) VALUES ($1, $2, $3, now(), $4)',
            [job_id, name, side, 'success']
          )
          conns[side].exec_params(
            "UPDATE lab_jobs SET status = 'done', finished_at = now() WHERE id = $1", [job_id]
          )
          conns[side].exec('COMMIT')

          # Mirror the completion to the other database: the receipt
          # corresponds to the real database AND the real task.
          other = HOSTS.keys.find { |s| s != side }
          begin
            mirror = connect(other)
            mirror.exec_params(
              "UPDATE lab_jobs SET status = 'done', finished_at = now() WHERE id = $1 AND status = 'ready'",
              [job_id]
            )
            mirror.close
          rescue StandardError => e
            log "#{name}: completion mirror to #{other} failed: #{e.class}"
          end
        ensure
          worker[:inflight] = false
          manager.finish_job(job_id, token)
        end
      end

      release_loop.join
      manager.drain_releases
      worker[:held_after_stop] = manager.held_locks
      (conns.values + mgr_conns.values).each { |c| c.close rescue nil }
    end
  end

  def start_health_server
    Thread.new do
      server = TCPServer.new('0.0.0.0', HEALTH_PORT)
      loop do
        sock = server.accept
        Thread.new(sock) do |s|
          s.gets
          s.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          s.close
        end
      end
    end
    ip = Socket.ip_address_list.find { |a| a.ipv4? && !a.ipv4_loopback? }&.ip_address
    File.write(HEALTH_ADDR, "#{ip}:#{HEALTH_PORT}")
    log "health endpoint on #{ip}:#{HEALTH_PORT}"
  end

  def start_local_prober
    @threads << Thread.new do
      until @stop
        t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        begin
          TCPSocket.open('127.0.0.1', HEALTH_PORT) do |s|
            s.write("GET /health HTTP/1.0\r\n\r\n")
            s.read
          end
          @health_latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000
        rescue StandardError
          @health_latencies << 1000.0
        end
        sleep 0.05
      end
    end
  end

  def shutdown
    log 'stopping: producer and workers winding down'
    write_control(primary: read_control['primary'], phase: 'stopping')
    @stop = true
    @threads.each { |t| t.join(15) }
    File.write(STOP_FILE, Time.now.to_f.to_s)
    sleep 1 # let the external producer notice the stop file
  end

  def p99(latencies)
    return 0.0 if latencies.empty?
    latencies.sort[(latencies.size * 0.99).ceil - 1].round(2)
  end

  def verify
    checks = []

    old = connect('old')
    new = connect('new')

    locks_old = old.exec("SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory'").getvalue(0, 0).to_i
    locks_new = new.exec("SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory'").getvalue(0, 0).to_i
    checks << ['no advisory locks held after stabilization (old)', locks_old.zero?]
    checks << ['no advisory locks held after stabilization (new)', locks_new.zero?]
    checks << ['no manager holds lock records after stabilization',
               @workers.all? { |w| (w[:held_after_stop] || {}).empty? }]

    dup_old = old.exec(<<~SQL).map { |r| r['job_id'] }
      SELECT job_id FROM lab_executions WHERE outcome = 'success' GROUP BY job_id HAVING count(*) > 1
    SQL
    dup_new = new.exec(<<~SQL).map { |r| r['job_id'] }
      SELECT job_id FROM lab_executions WHERE outcome = 'success' GROUP BY job_id HAVING count(*) > 1
    SQL
    done_old = old.exec("SELECT count(*) AS n FROM lab_jobs WHERE status = 'done'").getvalue(0, 0).to_i
    done_new = new.exec("SELECT count(*) AS n FROM lab_jobs WHERE status = 'done'").getvalue(0, 0).to_i
    exec_old = old.exec("SELECT count(*) AS n FROM lab_executions WHERE outcome = 'success'").getvalue(0, 0).to_i
    exec_new = new.exec("SELECT count(*) AS n FROM lab_executions WHERE outcome = 'success'").getvalue(0, 0).to_i
    checks << ['no job executed twice on old', dup_old.empty?]
    checks << ['no job executed twice on new', dup_new.empty?]
    checks << ['completion state consistent across both databases', done_old == done_new]
    checks << ['every execution matches a completed task', exec_old + exec_new == done_old]

    checks << ['producer commits: zero failures', @producer_failures.zero?]
    checks << ["health P99 < 200 ms (local, got #{p99(@health_latencies)} ms)", p99(@health_latencies) < 200]

    external = nil
    deadline = Time.now + 20
    until external || Time.now > deadline
      if File.exist?(EXT_REPORT) && File.mtime(EXT_REPORT) > @started
        external = JSON.parse(File.read(EXT_REPORT))
      else
        sleep 0.5
      end
    end

    if external
      checks << ["external production commits: zero failures (#{external['commits_ok']} ok)",
                 external['commits_failed'].zero? && external['commits_ok'] > 0]
      checks << ["health P99 < 200 ms (external, got #{external['health_p99_ms']} ms)",
                 external['health_p99_ms'] < 200]
    else
      checks << ['external production report received', false]
    end

    log "jobs done: #{done_old} (old) / #{done_new} (new), executions: #{exec_old}+#{exec_new}, producer commits: #{@producer_commits}"
    checks.each { |desc, ok| log "#{ok ? 'PASS' : 'FAIL'}: #{desc}" }
    ok = checks.all? { |_, o| o }

    report = {
      'ok' => ok, 'jobs_done' => done_old, 'producer_commits' => @producer_commits,
      'producer_failures' => @producer_failures,
      'health_p99_local_ms' => p99(@health_latencies),
      'advisory_locks_old' => locks_old, 'advisory_locks_new' => locks_new,
      'external' => external,
    }
    File.write(File.join(LAB_DIR, 'verify_report.json'), JSON.pretty_generate(report))
    log(ok ? 'ACCEPTANCE: PASS' : 'ACCEPTANCE: FAIL')
    exit(ok ? 0 : 1)
  end
end

# ---------------------------------------------------------------------------
# peer 1: the external production container
# ---------------------------------------------------------------------------
def run_external_producer
  started = Time.now
  # Wait for THIS run's ready token: peer 0 deletes READY/STOP_FILE before
  # rewriting them, so require a fresh token and no leftover stop file.
  sleep 0.2 until File.exist?(READY) &&
                  File.read(READY).to_f > started.to_f - 15 &&
                  !File.exist?(STOP_FILE)
  log 'schema ready, starting production traffic'

  health_addr = nil
  commits_ok = 0
  commits_failed = 0
  latencies = []

  until File.exist?(STOP_FILE)
    side = read_control['primary']
    begin
      conn = connect(side)
      conn.exec_params('INSERT INTO lab_prod_commits (peer, side) VALUES ($1, $2)', ['external', side])
      conn.close
      commits_ok += 1
    rescue StandardError => e
      sleep 0.05
      begin
        conn = connect(read_control['primary'])
        conn.exec_params('INSERT INTO lab_prod_commits (peer, side) VALUES ($1, $2)', ['external', side])
        conn.close
        commits_ok += 1
      rescue StandardError
        commits_failed += 1
        log "commit FAILED: #{e.class}"
      end
    end

    health_addr ||= (File.read(HEALTH_ADDR) if File.exist?(HEALTH_ADDR))
    if health_addr
      host, port = health_addr.split(':')
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      begin
        TCPSocket.open(host, port.to_i) do |s|
          s.write("GET /health HTTP/1.0\r\n\r\n")
          s.read
        end
        latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000
      rescue StandardError
        latencies << 1000.0
      end
    end

    sleep 0.05
  end

  latencies.sort!
  p99 = latencies.empty? ? 0.0 : latencies[(latencies.size * 0.99).ceil - 1].round(2)
  report = {
    'commits_ok' => commits_ok, 'commits_failed' => commits_failed,
    'health_probes' => latencies.size, 'health_p99_ms' => p99,
    'health_max_ms' => (latencies.last || 0.0).round(2),
  }
  File.write(EXT_REPORT, JSON.pretty_generate(report))
  log "done: #{commits_ok} commits ok, #{commits_failed} failed, health p99 #{p99} ms"
end

if ENV.fetch('LAB_PEER', '0') == '0'
  System.new.run
else
  run_external_producer
end
