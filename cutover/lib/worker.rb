# frozen_string_literal: true

require_relative 'cutover'

module Cutover
  # One unit of device work: acquire (mutually exclusive), run the calibration,
  # settle idempotently, release. Every outcome is recorded as a metric row.
  class Worker
    attr_reader :router, :peer, :holder

    def initialize(router:, peer:)
      @router = router
      @peer = peer
      @holder = "peer#{peer}"
    end

    def manager_for(cluster)
      LeaseManager.new(router, cluster)
    end

    # Run a single device attempt end to end. Returns the recorded metric.
    def process_once(device_id:, attempt_no:, phase:, work_seconds: 0.02)
      start = monotime
      gen = router.generation
      cluster = router.role_for_generation(gen)
      mgr = manager_for(cluster)
      lease = nil
      result = begin
        lease = mgr.acquire(device_id: device_id, holder: holder,
                            app_name: app_name(device_id, attempt_no))
        do_work(work_seconds, lease[:lease_id], mgr)
        settle_with_retry(mgr, lease, device_id, attempt_no)
        'settled'
      rescue Busy, PeerBusy, PeerUnavailable => e
        e.class.name.split('::').last
      rescue StaleLease
        'stale'
      rescue StandardError => e
        "error:#{e.class}"
      ensure
        safe_release(mgr, lease) if lease
      end

      elapsed = ((monotime - start) * 1000.0).round(3)
      metric = {
        peer: peer, holder: holder, device_id: device_id, attempt_no: attempt_no,
        phase: phase, cluster: cluster, result: result, elapsed_ms: elapsed,
        fencing_token: lease&.dig(:fencing_token), settle_id: lease&.dig(:lease_id),
      }
      router.record_metric(metric)
      metric
    end

    # Hold a lease for hold_seconds, taking pg_locks evidence at the midpoint.
    # The dedicated session-lock connection keeps a real, observable advisory
    # lock for the whole hold while the durable lease row enforces exclusivity.
    def hold_long(device_id:, attempt_no:, phase:, hold_seconds:, settle_amount: 100)
      cluster = router.role_for_generation(router.generation)
      mgr = manager_for(cluster)
      lease = mgr.acquire(device_id: device_id, holder: holder,
                          app_name: app_name(device_id, attempt_no))
      session_app = "lock:#{holder}:#{device_id}"
      conn = nil
      begin
        conn, = mgr.open_session_lock(device_id, holder)
        sleep hold_seconds.to_f / 2
        locks = mgr.snapshot_locks!(device_id: device_id, holder_app: session_app)
        sleep hold_seconds.to_f / 2
        settle_with_retry(mgr, lease, device_id, attempt_no, amount: settle_amount)
        { lease: lease, cluster: cluster, locks: locks }
      ensure
        mgr.close_session_lock(conn) if conn
        safe_release(mgr, lease)
      end
    end

    def settle_with_retry(mgr, lease, device_id, attempt_no, amount: 100)
      Retry.on_connection_fail(attempts: 4, base_sleep: 0.05) do
        mgr.settle(lease_id: lease[:lease_id], device_id: device_id,
                   attempt_no: attempt_no, holder: holder, amount: amount)
      end
    rescue AlreadySettled
      :already_settled
    end

    private

    def do_work(seconds, lease_id, mgr)
      sleep seconds.to_f
      mgr.heartbeat(lease_id)
    end

    def safe_release(mgr, lease)
      mgr.release(lease[:lease_id])
    rescue StandardError
      begin
        mgr.mark_aborted(lease[:lease_id], 'aborted_error')
      rescue StandardError
        nil
      end
    end

    def app_name(device_id, attempt_no)
      "#{holder}:#{device_id}:#{attempt_no}"
    end

    def monotime
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end

  # Deterministic "connection lost at settlement" injection on a raw pg
  # connection (so the victim backend is known exactly). Two kill points cover
  # both outcomes of a dropped connection; in each case a normal idempotent
  # retry must leave exactly one ledger row.
  class FailureInjector
    HOLD_KEY = 812_345_678

    def initialize(router:, worker:, cluster:, lease:, device_id:, attempt_no:)
      @router = router
      @worker = worker
      @cluster = cluster
      @lease = lease
      @device = device_id
      @attempt = attempt_no
      @mgr = LeaseManager.new(router, cluster)
    end

    # Kill during the open transaction, before COMMIT. The server rolls the
    # INSERT back; the retry performs the single settlement.
    def kill_before_commit
      victim = @mgr.build_pg_connection
      holdkey = HOLD_KEY
      begin
        victim.exec("SELECT set_config('application_name','kill-bc-#{@attempt}',false)")
        victim.exec('BEGIN')
        victim.exec('SELECT pg_advisory_xact_lock($1)', [holdkey])
        victim.exec(@mgr.settle_insert_sql(@lease[:lease_id], @device, @attempt,
                                           @worker.holder, @lease[:fencing_token], 100))
        killer = Thread.new { terminate_when_lock_waiting(victim.backend_pid, holdkey) }
        begin
          victim.exec('COMMIT') # blocks until the watcher terminates this backend
        rescue PG::Error, IOError, EOFError
          # Expected: backend terminated while COMMIT was blocked.
        end
        killer.join(10)
      ensure
        victim&.close rescue nil
      end
      finish_and_verify('before_commit')
    end

    # Kill strictly after COMMIT has durably committed. The retry finds the
    # existing row and must not insert a second one.
    def kill_after_commit
      victim = @mgr.build_pg_connection
      holdkey = HOLD_KEY + 1
      begin
        victim.exec("SELECT set_config('application_name','kill-ac-#{@attempt}',false)")
        victim.exec('BEGIN')
        victim.exec('SELECT pg_advisory_xact_lock($1)', [holdkey])
        victim.exec(@mgr.settle_insert_sql(@lease[:lease_id], @device, @attempt,
                                           @worker.holder, @lease[:fencing_token], 100))
        killer = Thread.new { terminate_when_in_commit(victim.backend_pid, holdkey) }
        begin
          victim.exec('COMMIT') # reaches server and commits, then connection is killed
        rescue PG::Error, IOError, EOFError
          # Expected: backend terminated at/just after COMMIT.
        end
        killer.join(10)
        # Make sure the commit became durable before the retry decides.
        wait_until_settled
      ensure
        victim&.close rescue nil
      end
      finish_and_verify('after_commit')
    end

    private

    def finish_and_verify(point)
      outcome = @worker.settle_with_retry(@mgr, @lease, @device, @attempt)
      count = @mgr.db[:settlements].where(lease_id: @lease[:lease_id]).count
      raise "double settlement (#{point}, #{count} rows)" unless count == 1

      { kill_point: point, retry_outcome: outcome, settlement_rows: count }
    end

    def wait_until_settled
      deadline = monotime + 10
      loop do
        return if @mgr.db[:settlements].where(lease_id: @lease[:lease_id]).any?
        break if monotime >= deadline

        sleep 0.01
      end
    end

    # Take the same advisory xact lock on a watcher connection, then terminate
    # the victim: its COMMIT is queued behind our lock, so the kill provably
    # happens before that COMMIT can complete.
    def terminate_when_lock_waiting(victim_pid, holdkey)
      watcher = @mgr.build_pg_connection
      begin
        watcher.exec('SELECT pg_advisory_lock($1)', [holdkey])
        wait_for_state(victim_pid, %w[active idle in transaction])
        @mgr.db.fetch('SELECT pg_terminate_backend(?) ok', victim_pid).first[:ok]
      ensure
        watcher&.close
      end
    end

    # Let the victim's COMMIT start (it blocks on the watcher's lock), release
    # the lock so COMMIT proceeds and commits, then terminate the backend while
    # its result is in flight / before the client learns of it.
    def terminate_when_in_commit(victim_pid, holdkey)
      watcher = @mgr.build_pg_connection
      begin
        watcher.exec('SELECT pg_advisory_lock($1)', [holdkey])
        wait_for_query(victim_pid, 'COMMIT')
        watcher.exec('SELECT pg_advisory_unlock($1)', [holdkey])
        sleep 0.02 # give the server time to commit and durably write the row
        @mgr.db.fetch('SELECT pg_terminate_backend(?) ok', victim_pid).first[:ok]
      ensure
        watcher&.close
      end
    end

    def wait_for_state(pid, states)
      deadline = monotime + 10
      loop do
        row = @mgr.db.fetch('SELECT state FROM pg_stat_activity WHERE pid = ?', pid).first
        return if row && states.include?(row[:state])
        break if monotime >= deadline

        sleep 0.005
      end
    end

    def wait_for_query(pid, fragment)
      deadline = monotime + 10
      loop do
        row = @mgr.db.fetch('SELECT state, query FROM pg_stat_activity WHERE pid = ?', pid).first
        return if row && row[:query].to_s.include?(fragment)
        break if monotime >= deadline

        sleep 0.005
      end
    end

    def monotime
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
