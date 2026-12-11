# frozen_string_literal: true

require 'spec_helper'
require 'securerandom'

# Regression coverage for the cutover failure mode where Que.connection_proc
# is reloaded to an independent database while a business transaction started
# through the previous pool is still open on the current thread. The enqueue
# (and the surrounding commit/rollback) must stay bound to the transaction's
# original connection instead of being persisted on the replacement target.
describe Que::ConnectionPool do
  def affinity_connections
    [NEW_PG_CONNECTION.call, NEW_PG_CONNECTION.call]
  end

  def pool_for(conn)
    Que::ConnectionPool.new { |&block| block.call(conn) }
  end

  it 'keeps a rolled-back crossing enqueue inside the original transaction' do
    old_conn, new_conn = affinity_connections
    old_pool = pool_for(old_conn)
    biz = "affinity-rollback-#{SecureRandom.hex(8)}"

    Que.pool = old_pool
    begin
      Que.transaction do
        Que.execute 'CREATE TEMP TABLE affinity_biz (biz_id text)'
        Que.execute 'INSERT INTO affinity_biz (biz_id) VALUES ($1)', [biz]

        # The connection target is hot-reloaded after the transaction started.
        Que.connection_proc = ->(&block) { block.call(new_conn) }

        Que::Job.enqueue(biz)

        # Nested Que work must still observe the original transaction backend.
        routed_pid = Que.execute('SELECT pg_backend_pid() AS pid').first[:pid]
        assert_equal old_conn.backend_pid, routed_pid

        raise Que::Error, 'simulated business rollback'
      end
    rescue Que::Error
      # Expected rollback path.
    ensure
      Que.pool = DEFAULT_QUE_POOL
    end

    old_jobs = old_conn.async_exec(
      "SELECT count(*) AS n FROM que_jobs WHERE job_class = 'Que::Job' AND args->>0 = $1", [biz],
    ).first['n'].to_i
    new_jobs = new_conn.async_exec(
      "SELECT count(*) AS n FROM que_jobs WHERE job_class = 'Que::Job' AND args->>0 = $1", [biz],
    ).first['n'].to_i

    assert_equal 0, old_jobs, 'the rolled-back transaction must not leave the job on the original side'
    assert_equal 0, new_jobs, 'the reloaded target must not receive an orphaned job'
  ensure
    old_conn&.close
    new_conn&.close
  end

  it 'binds a committed crossing enqueue to the original transaction exactly once' do
    old_conn, new_conn = affinity_connections
    old_pool = pool_for(old_conn)
    biz = "affinity-commit-#{SecureRandom.hex(8)}"

    Que.pool = old_pool
    begin
      Que.transaction do
        Que.execute 'CREATE TEMP TABLE affinity_biz_commit (biz_id text) ON COMMIT DROP'
        Que.execute 'INSERT INTO affinity_biz_commit (biz_id) VALUES ($1)', [biz]

        Que.connection_proc = ->(&block) { block.call(new_conn) }

        job = Que::Job.enqueue(biz)
        assert_equal biz, job.que_attrs[:args].first

        routed_pid = Que.execute('SELECT pg_backend_pid() AS pid').first[:pid]
        assert_equal old_conn.backend_pid, routed_pid
      end
    ensure
      Que.pool = DEFAULT_QUE_POOL
    end

    old_jobs = old_conn.async_exec(
      "SELECT id FROM que_jobs WHERE job_class = 'Que::Job' AND args->>0 = $1", [biz],
    ).to_a
    new_jobs = new_conn.async_exec(
      "SELECT id FROM que_jobs WHERE job_class = 'Que::Job' AND args->>0 = $1", [biz],
    ).to_a

    assert_equal 1, old_jobs.length, 'the committed crossing transaction owns exactly one job'
    assert_equal 0, new_jobs.length, 'no job may be written to the reloaded target'
  ensure
    old_conn&.close
    new_conn&.close
  end

  it 'still rejects a pool proc that is not reentrant within the same pool' do
    first_conn = NEW_PG_CONNECTION.call
    second_conn = NEW_PG_CONNECTION.call
    calls = 0
    test_pool =
      Que::ConnectionPool.new do |&block|
        calls += 1
        block.call(calls == 1 ? first_conn : second_conn)
      end

    test_pool.checkout do |conn|
      assert_equal first_conn.backend_pid, conn.wrapped_connection.backend_pid
      error = assert_raises(Que::Error) { test_pool.checkout {} }
      assert_match(/is not reentrant/, error.message)
    end
  ensure
    first_conn&.close
    second_conn&.close
  end

  it 'does not leak transaction affinity after the outer checkout frame ends' do
    conn = NEW_PG_CONNECTION.call
    test_pool = pool_for(conn)

    test_pool.checkout do |c|
      c.execute 'BEGIN'
      assert Que::ConnectionPool.active_transaction_connection
      c.execute 'ROLLBACK'
    end

    assert_nil Que::ConnectionPool.active_transaction_connection
  ensure
    conn&.close
  end
end
