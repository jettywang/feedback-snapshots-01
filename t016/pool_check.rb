# frozen_string_literal: true
# Standalone checks for Que::ConnectionPool semantics after the affinity change.
require 'pg'
require 'que'
require_relative 'harness'

cfg = { host: ENV.fetch('LAB_OLD_HOST'), port: ENV.fetch('LAB_OLD_PORT').to_i,
        user: ENV.fetch('LAB_USER','lab'), password: ENV.fetch('LAB_PASSWORD','lab'),
        dbname: ENV.fetch('LAB_DB','lab') }
conn = PG::Connection.open(cfg)
conn.async_exec('SET client_min_messages TO warning')
T016::Db.migrate_que!(conn)
conn.async_exec('SET client_min_messages TO warning')
$failures = []
def check(name)
  yield
  puts "PASS #{name}"
rescue => e
  $failures << [name, e]
  puts "FAIL #{name}: #{e.class}: #{e.message}"
end

pool = Que::ConnectionPool.new { |&b| b.call(conn) }

check('top-level checkout yields Que::Connection') do
  pool.checkout { |c| raise unless c.is_a?(Que::Connection) }
end

check('same-pool nested checkout reuses wrapper') do
  outer = inner = nil
  pool.checkout do |c1|
    outer = c1
    pool.checkout { |c2| inner = c2 }
  end
  raise 'wrapper mismatch' unless outer.equal?(inner)
end

check('execute inside checkout stays on same backend') do
  pool.checkout do
    p1 = pool.execute('SELECT pg_backend_pid() AS p').first[:p]
    p2 = pool.execute('SELECT pg_backend_pid() AS p').first[:p]
    raise "pid mismatch #{p1} vs #{p2}" unless p1 == p2 && p1 == conn.backend_pid
  end
end

check('non-reentrant same-pool proc raises') do
  c2 = PG::Connection.open(cfg)
  calls = 0
  bad = Que::ConnectionPool.new do |&b|
    calls += 1
    b.call(calls == 1 ? conn : c2)
  end
  begin
    bad.checkout { bad.checkout {} }
    raise 'expected Que::Error'
  rescue Que::Error => e
    raise unless e.message.include?('is not reentrant')
  ensure
    c2.close
  end
end

check('stack affinity is nil outside frames') do
  raise unless Que::ConnectionPool.active_transaction_connection.nil?
end

check('standard Que.transaction commit persists business + job atomically') do
  Que.pool = pool
  conn.async_exec('DELETE FROM que_jobs WHERE job_class = $1', ['PoolCheckJob'])
  biz = "POOL-COMMIT-#{Process.pid}-#{rand(1_000_000)}"
  Que.transaction do
    Que.execute('CREATE TEMP TABLE pc_biz (biz text)')
    Que.execute('INSERT INTO pc_biz VALUES ($1)', [biz])
    Que::Job.enqueue(biz, job_options: { job_class: 'PoolCheckJob' })
  end
  row = conn.async_exec("SELECT count(*) AS n FROM que_jobs WHERE job_class='PoolCheckJob' AND args->>0=$1", [biz]).first
  raise "expected 1 job, got #{row['n']}" unless row['n'].to_i == 1
end

check('standard Que.transaction rollback removes the enqueued job') do
  Que.pool = pool
  biz = "POOL-ROLLBACK-#{Process.pid}-#{rand(1_000_000)}"
  begin
    Que.transaction do
      Que.execute('CREATE TEMP TABLE pc_biz_rb (biz text)')
      Que.execute('INSERT INTO pc_biz_rb VALUES ($1)', [biz])
      Que::Job.enqueue(biz, job_options: { job_class: 'PoolCheckJob' })
      raise Que::Error, 'boom'
    end
  rescue Que::Error
  end
  row = conn.async_exec("SELECT count(*) AS n FROM que_jobs WHERE job_class='PoolCheckJob' AND args->>0=$1", [biz]).first
  raise "expected 0 jobs after rollback, got #{row['n']}" unless row['n'].to_i == 0
end

puts "POOL_CHECK_RESULT failures=#{$failures.length}"
exit($failures.empty? ? 0 : 2)
