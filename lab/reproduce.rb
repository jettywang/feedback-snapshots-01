# frozen_string_literal: true

# Deterministic reproduction of the incident, then the same timeline with
# the fix applied. Run inside the lab container:
#
#   ruby lab/reproduce.rb
#
# Incident timeline (vulnerable run):
#   1. Client A locks job 42 on the OLD database; its worker runs it.
#   2. The worker finishes: the completion receipt is committed on OLD,
#      but the release is still sitting in the queue.
#   3. Cutover: A's connection is re-pointed to the NEW database.
#   4. A's poller finds the dual-written job 42 on NEW and locks it there;
#      a second execution starts.
#   5. The release loop drains the STALE queued release -> the
#      same-numbered lock on NEW disappears.
#   6. Client B can now lock job 42 on NEW as well -> two clients run the
#      same job concurrently and both commit success.
#
# Fixed run: same timeline, plus a second job that is still in flight at
# cutover, showing the three protections:
#   a. stale queued releases are dropped when the connection is re-pointed;
#   b. late releases from a previous epoch are discarded at drain time and
#      never touch the new side's locks;
#   c. completion receipts are mirrored, so the new side's poller skips
#      jobs already completed on the old side.

require 'pg'
require_relative 'lock_manager'

JOB_DONE = 42 # finished on OLD before cutover
JOB_LATE = 43 # still in flight on OLD at cutover, late release afterwards

def log(msg)
  puts format('%-9s %s', Time.now.strftime('%H:%M:%S.%L'), msg)
end

def connect(host)
  PG.connect(
    host: host, port: ENV.fetch('LAB_OLD_PORT', 5432),
    user: ENV.fetch('LAB_USER'), password: ENV.fetch('LAB_PASSWORD'),
    dbname: ENV.fetch('LAB_DB'),
  )
end

def setup_schema(conn)
  conn.exec(<<~SQL)
    DROP TABLE IF EXISTS lab_executions;
    DROP TABLE IF EXISTS lab_jobs;
    CREATE TABLE lab_jobs (
      id          bigint PRIMARY KEY,
      status      text NOT NULL DEFAULT 'ready',
      finished_at timestamptz
    );
    CREATE TABLE lab_executions (
      id          bigserial PRIMARY KEY,
      job_id      bigint NOT NULL,
      worker      text NOT NULL,
      side        text NOT NULL,
      started_at  timestamptz NOT NULL DEFAULT now(),
      finished_at timestamptz,
      outcome     text
    );
  SQL
end

def advisory_locks(conn, job_id)
  conn.exec_params(
    "SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory' AND objid = \$1",
    [job_id]
  ).getvalue(0, 0).to_i
end

def successes(conn, job_id)
  conn.exec_params(
    "SELECT count(*) AS n FROM lab_executions WHERE job_id = \$1 AND outcome = 'success'",
    [job_id]
  ).getvalue(0, 0).to_i
end

def record_execution(conn, job_id, worker, side)
  conn.exec_params(
    'INSERT INTO lab_executions (job_id, worker, side, finished_at, outcome) VALUES ($1, $2, $3, now(), $4)',
    [job_id, worker, side, 'success']
  )
end

def mark_done(conn, job_id)
  conn.exec_params("UPDATE lab_jobs SET status = 'done', finished_at = now() WHERE id = $1", [job_id])
end

def status_on(conn, job_id)
  conn.exec_params('SELECT status FROM lab_jobs WHERE id = $1', [job_id]).getvalue(0, 0)
end

def run_vulnerable(old, new)
  log '=== scenario: vulnerable (the incident) ==='
  manager_a = LabLock::LockManager.new(name: 'client-a', mode: :vulnerable, logger: ->(m) { log "  A: #{m}" })
  manager_b = LabLock::LockManager.new(name: 'client-b', mode: :vulnerable, logger: ->(m) { log "  B: #{m}" })

  # 1. A attaches to OLD and locks job 42.
  manager_a.attach(old, 'old')
  token_a = manager_a.try_lock(JOB_DONE)
  raise 'A could not lock on old' unless token_a

  # 2. A's worker runs the job on OLD and commits the completion receipt.
  old.exec('BEGIN')
  record_execution(old, JOB_DONE, 'client-a', 'old')
  mark_done(old, JOB_DONE)
  old.exec('COMMIT')
  log '  A: completion receipt committed on OLD'

  # ...but the release is still queued when the old database nears exit.
  manager_a.finish_job(JOB_DONE, token_a)
  log "  A: release still queued (#{manager_a.queued_releases} pending)"

  # 3. Cutover: A is re-pointed to the NEW database; the old session ends.
  manager_a.attach(new, 'new')
  old.close
  log '  A: old session closed (its locks on OLD died with it)'

  # 4. A's poller finds the dual-written job 42 on NEW (still 'ready'
  #    there) and locks it; a second execution begins.
  log "  A: job #{JOB_DONE} on NEW is '#{status_on(new, JOB_DONE)}'"
  raise 'A could not lock on new' unless manager_a.try_lock(JOB_DONE)
  log '  A: second execution of the job starts on NEW'
  log "  NEW holds #{advisory_locks(new, JOB_DONE)} advisory lock(s) for job #{JOB_DONE}"

  # 5. The release loop drains the queued release from before the cutover.
  manager_a.drain_releases
  log "  NEW holds #{advisory_locks(new, JOB_DONE)} advisory lock(s) for job #{JOB_DONE}  <-- same-numbered lock gone"

  # 6. Client B polls NEW and takes the same lock while A is still running.
  manager_b.attach(connect(ENV.fetch('LAB_NEW_HOST')), 'new')
  token_b = manager_b.try_lock(JOB_DONE)
  log "  B: try_lock(#{JOB_DONE}) on NEW -> #{!!token_b}"
  raise 'expected B to grab the lock' unless token_b

  record_execution(new, JOB_DONE, 'client-b', 'new')
  log '  B: executed the job concurrently and committed success'
  record_execution(new, JOB_DONE, 'client-a', 'new')
  log '  A: second execution also committed success'

  manager_a.finish_job(JOB_DONE, token_a)
  manager_a.drain_releases
  manager_b.finish_job(JOB_DONE, token_b)
  manager_b.drain_releases

  check_old = connect(ENV.fetch('LAB_OLD_HOST'))
  total = successes(check_old, JOB_DONE) + successes(new, JOB_DONE)
  log "  successful executions of job #{JOB_DONE}: #{total} (two clients, overlapping)"
  ok = total >= 2
  log(ok ? '  => BUG REPRODUCED' : '  => bug NOT reproduced')
  ok
end

def run_fixed(old, new)
  log '=== scenario: fixed ==='
  manager_a = LabLock::LockManager.new(name: 'client-a', mode: :fixed, logger: ->(m) { log "  A: #{m}" })
  manager_b = LabLock::LockManager.new(name: 'client-b', mode: :fixed, logger: ->(m) { log "  B: #{m}" })
  checks = []

  # 1. A attaches to OLD and locks two jobs: 42 (will finish before
  #    cutover) and 43 (still in flight at cutover).
  manager_a.attach(old, 'old')
  token_done = manager_a.try_lock(JOB_DONE)
  token_late_old = manager_a.try_lock(JOB_LATE) # old-epoch worker's token

  # 2. Job 42 finishes on OLD. The completion receipt is committed on the
  #    database that owns the task AND mirrored to the new side, so the
  #    receipt corresponds to the real database and the real task.
  old.exec('BEGIN')
  record_execution(old, JOB_DONE, 'client-a', 'old')
  mark_done(old, JOB_DONE)
  old.exec('COMMIT')
  mark_done(new, JOB_DONE) # completion mirror (dual-written receipt)
  log '  A: completion for job 42 committed on OLD and mirrored to NEW'
  manager_a.finish_job(JOB_DONE, token_done)
  log "  A: release for job 42 still queued (#{manager_a.queued_releases} pending)"

  # 3. Cutover. Stale queued releases are dropped (protection a).
  manager_a.attach(new, 'new')
  old.close

  # 4. A's poller on NEW: job 42 shows the mirrored completion and is
  #    skipped (protection c); job 43 is still ready and is re-locked.
  log "  A: job #{JOB_DONE} on NEW is '#{status_on(new, JOB_DONE)}' -> skipped"
  checks << ['completion mirrored, job 42 not re-executed on NEW', status_on(new, JOB_DONE) == 'done']
  token_late_new = manager_a.try_lock(JOB_LATE)
  log "  A: job #{JOB_LATE} re-locked on NEW, execution starts"

  # 5. The old-epoch worker for job 43 finishes late (its commit on OLD
  #    failed as the old database exited) and its release arrives AFTER
  #    the cutover. It must be discarded, not applied to NEW (protection b).
  manager_a.finish_job(JOB_LATE, token_late_old) # the old worker's token
  outcomes = manager_a.drain_releases
  checks << ['late release discarded at drain time', outcomes == [[JOB_LATE, :discarded_stale]]]
  still = advisory_locks(new, JOB_LATE)
  log "  NEW still holds #{still} advisory lock(s) for job #{JOB_LATE} after the late release"
  checks << ["new-side lock for job #{JOB_LATE} untouched by the late release", still == 1]

  # 6. Client B cannot take job 43 while A runs it; job 42 is done.
  manager_b.attach(connect(ENV.fetch('LAB_NEW_HOST')), 'new')
  b_late = manager_b.try_lock(JOB_LATE)
  log "  B: try_lock(#{JOB_LATE}) on NEW -> #{!!b_late}"
  checks << ['client B locked out of the in-flight job', !b_late]

  # 7. A finishes job 43 on NEW; its own (current-epoch) release works.
  new.exec('BEGIN')
  record_execution(new, JOB_LATE, 'client-a', 'new')
  mark_done(new, JOB_LATE)
  new.exec('COMMIT')
  mark_done(old, JOB_LATE) rescue nil # mirror back; old may already be gone
  manager_a.finish_job(JOB_LATE, token_late_new)
  outcomes = manager_a.drain_releases
  checks << ['current-epoch release still works', outcomes == [[JOB_LATE, :released]]]

  # B sees both jobs done and executes nothing.
  [JOB_DONE, JOB_LATE].each do |job_id|
    if (token = manager_b.try_lock(job_id))
      manager_b.finish_job(job_id, token)
      manager_b.drain_releases
    end
    log "  B: job #{job_id} status '#{status_on(new, job_id)}' -> no execution"
  end

  check_old = connect(ENV.fetch('LAB_OLD_HOST'))
  checks << ['job 42 executed exactly once', successes(check_old, JOB_DONE) + successes(new, JOB_DONE) == 1]
  checks << ['job 43 executed exactly once', successes(check_old, JOB_LATE) + successes(new, JOB_LATE) == 1]
  checks << ['no advisory locks left on NEW', advisory_locks(new, JOB_DONE).zero? && advisory_locks(new, JOB_LATE).zero?]

  checks.each { |desc, ok| log "  #{ok ? 'PASS' : 'FAIL'}: #{desc}" }
  ok = checks.all? { |_, o| o }
  log(ok ? '  => FIX VERIFIED' : '  => fix did NOT hold')
  ok
end

old = connect(ENV.fetch('LAB_OLD_HOST'))
new = connect(ENV.fetch('LAB_NEW_HOST'))
setup_schema(old)
setup_schema(new)
[old, new].each do |conn|
  conn.exec_params('INSERT INTO lab_jobs (id) VALUES ($1), ($2)', [JOB_DONE, JOB_LATE])
end

bug = run_vulnerable(old, new)
puts

old = connect(ENV.fetch('LAB_OLD_HOST'))
new = connect(ENV.fetch('LAB_NEW_HOST'))
setup_schema(old)
setup_schema(new)
[old, new].each do |conn|
  conn.exec_params('INSERT INTO lab_jobs (id) VALUES ($1), ($2)', [JOB_DONE, JOB_LATE])
end

fix = run_fixed(old, new)
puts
log(bug && fix ? 'OVERALL: PASS (bug reproduced, fix verified)' : 'OVERALL: FAIL')
exit(bug && fix ? 0 : 1)
