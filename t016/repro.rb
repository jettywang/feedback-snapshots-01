# frozen_string_literal: true
# T016 reproduction: enqueue inside an active business transaction across a
# hot reload of Que.connection_proc (old DB -> independent new DB).
#
# Modes:
#   ruby t016/repro.rb setup     # create Que schema + business tables on both DBs
#   ruby t016/repro.rb single    # one deterministic crossing + rollback case
#   ruby t016/repro.rb check     # audit artifacts after a run
require 'pg'
require 'json'
require 'que'

$archive_runs = []

OLD = { host: ENV.fetch('LAB_OLD_HOST'), port: ENV.fetch('LAB_OLD_PORT').to_i, user: ENV.fetch('LAB_USER','lab'), password: ENV.fetch('LAB_PASSWORD','lab'), dbname: ENV.fetch('LAB_DB','lab') }
NEW = { host: ENV.fetch('LAB_NEW_HOST'), port: ENV.fetch('LAB_NEW_PORT').to_i, user: ENV.fetch('LAB_USER','lab'), password: ENV.fetch('LAB_PASSWORD','lab'), dbname: ENV.fetch('LAB_DB','lab') }

def connect(cfg)
  PG::Connection.open(cfg).tap { |c| c.async_exec("SET client_min_messages TO warning") }
end

def migrate_que!(conn)
  pool = Que::ConnectionPool.new { |&block| block.call(conn) }
  Que.pool = pool
  Que::Migrations.migrate!(version: Que::Migrations::CURRENT_VERSION)
end

def setup_side!(cfg, tag)
  conn = connect(cfg)
  migrate_que!(conn)
  conn.async_exec(<<~SQL)
    CREATE TABLE IF NOT EXISTS archive_requests (
      biz_id text PRIMARY KEY,
      side   text NOT NULL,
      outcome text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    )
  SQL
  conn.async_exec(<<~SQL)
    CREATE TABLE IF NOT EXISTS archive_runs (
      biz_id text PRIMARY KEY,
      side   text NOT NULL,
      ran_at timestamptz NOT NULL DEFAULT now()
    )
  SQL
  conn.close
  puts "SETUP_OK #{tag} #{cfg[:host]}:#{cfg[:port]}"
end

class ArchiveJob < Que::Job
  def run(biz_id, side: nil)
    Que.execute(
      "INSERT INTO archive_runs (biz_id, side) VALUES ($1, $2) " \
      "ON CONFLICT (biz_id) DO NOTHING",
      [biz_id, side.to_s],
    )
    $archive_runs << [biz_id, side]
  end
end

mode = ARGV[0] || 'single'

case mode
when 'setup'
  setup_side!(OLD, 'old')
  setup_side!(NEW, 'new')
when 'single'
  outcome = ENV.fetch('T016_OUTCOME', 'rollback')
  old_conn = connect(OLD)
  new_conn = connect(NEW)
  # clean prior artifacts for this deterministic biz key
  [old_conn, new_conn].each do |c|
    c.async_exec("DELETE FROM que_jobs WHERE job_class = 'ArchiveJob'")
    c.async_exec("DELETE FROM archive_requests")
    c.async_exec("DELETE FROM archive_runs")
  end

  old_proc = ->(&block) { block.call(old_conn) }
  new_proc = ->(&block) { block.call(new_conn) }
  Que.connection_proc = old_proc

  biz_id = "BIZ-#{outcome.upcase}-#{Process.pid}"
  puts "CASE outcome=#{outcome} biz=#{biz_id} old_pid=#{old_conn.backend_pid} new_pid=#{new_conn.backend_pid}"

  begin
    Que.transaction do
      # Business write on the old-side transaction (same Que checkout).
      Que.execute(
        "INSERT INTO archive_requests (biz_id, side, outcome) VALUES ($1,'old',$2)",
        [biz_id, outcome],
      )
      # --- cutover hot-reloads Que's connection target to the new library ---
      Que.connection_proc = new_proc
      # --- late enqueue after the reload ---
      job = ArchiveJob.enqueue(biz_id, side: 'old')
      routed_pid = Que.pool.checkout { |c| c.wrapped_connection.backend_pid }
      puts "ENQUEUED id=#{job.que_attrs[:id].inspect} routed_backend=#{routed_pid} old_backend=#{old_conn.backend_pid}"
      raise Que::Error, 'simulated business rollback after enqueue' if outcome == 'rollback'
    end
  rescue Que::Error => e
    puts "OUTER_ROLLED_BACK #{e.class}: #{e.message}"
  ensure
    # Make sure the old session's transaction is conclusively settled.
    old_conn.async_exec('ROLLBACK') rescue nil
  end

  old_jobs = old_conn.async_exec("SELECT id, args->>0 AS biz FROM que_jobs WHERE job_class='ArchiveJob'").to_a
  new_jobs = new_conn.async_exec("SELECT id, args->>0 AS biz FROM que_jobs WHERE job_class='ArchiveJob'").to_a
  old_biz = old_conn.async_exec("SELECT biz_id, outcome FROM archive_requests").to_a
  new_biz = new_conn.async_exec("SELECT biz_id, outcome FROM archive_requests").to_a
  puts "OLD_JOBS=#{JSON.generate(old_jobs)}"
  puts "NEW_JOBS=#{JSON.generate(new_jobs)}"
  puts "OLD_BIZ=#{JSON.generate(old_biz)}"
  puts "NEW_BIZ=#{JSON.generate(new_biz)}"

  violations = []
  orphan_on_new = new_jobs.any? { |j| j['biz'] == biz_id }
  job_on_old    = old_jobs.any? { |j| j['biz'] == biz_id }
  biz_on_old    = old_biz.any? { |b| b['biz_id'] == biz_id }
  biz_on_new    = new_biz.any? { |b| b['biz_id'] == biz_id }

  if outcome == 'rollback'
    # The revoked business write must leave no job artifact on either library.
    violations << 'orphan_job_on_new' if orphan_on_new
    violations << 'job_left_on_old'   if job_on_old
    violations << 'biz_committed_old' if biz_on_old
    violations << 'biz_on_new'        if biz_on_new
  else
    # A real crossing commit must be associated with exactly one job, on the
    # same library/transaction as the business write (old), never on new.
    violations << 'missing_job_on_old'  unless job_on_old
    violations << 'orphan_job_on_new'   if orphan_on_new
    violations << 'missing_biz_on_old'  unless biz_on_old
    violations << 'biz_on_new'          if biz_on_new

    # Execute the valid job through Que's own run path against the old side
    # and confirm it produces exactly one archive side effect there.
    Que.connection_proc = old_proc
    que_row = Que.execute(
      "SELECT * FROM que_jobs WHERE job_class='ArchiveJob' AND args->>0=$1",
      [biz_id],
    ).first
    raise 'committed crossing job not found via Que' unless que_row
    ArchiveJob.new(que_row)._run(reraise_errors: true)
    old_runs = old_conn.async_exec("SELECT biz_id FROM archive_runs WHERE biz_id=$1", [biz_id]).to_a
    new_runs = new_conn.async_exec("SELECT biz_id FROM archive_runs WHERE biz_id=$1", [biz_id]).to_a
    puts "OLD_RUNS=#{JSON.generate(old_runs)} NEW_RUNS=#{JSON.generate(new_runs)}"
    violations << 'archive_not_executed_on_old' unless old_runs.one? { |r| r['biz_id'] == biz_id }
    violations << 'archive_ran_on_new'          if new_runs.any? { |r| r['biz_id'] == biz_id }
  end

  puts "VERDICT outcome=#{outcome} violations=#{JSON.generate(violations)}"
  exit(violations.empty? ? 0 : 2)
when 'check'
  # audit mode used by the load driver / checker
  old_conn = connect(OLD); new_conn = connect(NEW)
  def rows(c, sql); c.async_exec(sql).to_a; end
  puts JSON.generate({
    old_jobs: rows(old_conn, "SELECT id, args->>0 AS biz, kwargs->>'side' AS side FROM que_jobs WHERE job_class='ArchiveJob'"),
    new_jobs: rows(new_conn, "SELECT id, args->>0 AS biz, kwargs->>'side' AS side FROM que_jobs WHERE job_class='ArchiveJob'"),
    old_biz: rows(old_conn, "SELECT biz_id, side, outcome FROM archive_requests"),
    new_biz: rows(new_conn, "SELECT biz_id, side, outcome FROM archive_requests"),
    old_runs: rows(old_conn, "SELECT biz_id, side FROM archive_runs"),
    new_runs: rows(new_conn, "SELECT biz_id, side FROM archive_runs"),
  })
else
  abort "unknown mode #{mode}"
end
