# frozen_string_literal: true

require_relative 'identity'
require_relative 'terminal_sync'

module Que
  module DualWrite
    # Drains jobs owned by one node with a strict claim/lease/fence protocol.
    #
    # Exactly-once reasoning:
    #   * A job is claimed by an atomic conditional UPDATE that only matches rows
    #     this node owns and which are ready (or whose prior lease has expired).
    #     `FOR UPDATE SKIP LOCKED` plus the single owner_node makes the database
    #     serialize competing claims: at most one worker holds a valid lease for
    #     a given global id at any instant.
    #   * While that lease is alive no other worker can match the row, so there
    #     is no second execution ("the old lock stays valid, no duplicate run").
    #   * A heartbeat extends the lease while work is in flight. If this worker
    #     stalls or dies, the lease eventually expires and another worker claims
    #     the job - the job is never lost.
    #   * Each claim records the row's fence_epoch. A takeover bumps the epoch
    #     and re-homes the job; the deposed worker's completion write carries the
    #     stale epoch and the conditional UPDATE affects zero rows, so it cannot
    #     commit an output after being fenced out.
    #   * NOTIFY only unblocks the poll loop. Every action re-reads the
    #     authoritative row, so a late hint (including one whose local id matches
    #     an unrelated job on the other database) is a harmless no-op.
    #   * The business output and the success flip commit in one transaction,
    #     keyed by global id. Replays hit the unique constraint and change
    #     nothing, keeping the output count exactly correct.
    class Worker
      DEFAULT_LEASE_SECONDS = 30
      HEARTBEAT_INTERVAL_SECONDS = 0.05
      POLL_INTERVAL_SECONDS = 0.1

      attr_reader :node, :identity

      def initialize(cluster:, node:, handler:, identity:, lease_seconds: DEFAULT_LEASE_SECONDS)
        @cluster = cluster
        @node = node
        @handler = handler
        @identity = identity
        @lease_seconds = lease_seconds
        @running = false
      end

      def start
        @running = true
        @thread = Thread.new { run_loop }
        @thread.abort_on_exception = false
        @thread
      end

      def stop
        @running = false
        @thread&.join(5)
      end

      def running?
        @running
      end

      # Claim and process one batch; exposed so tests can drive a single tick.
      def tick(batch_size: 8)
        return 0 unless @cluster.processing_allowed?(@node)

        claimed = claim_batch(batch_size)
        claimed.each { |job| process(job) }
        claimed.size
      end

      private

      def run_loop
        listen_conn = PG.connect(@node.instance_variable_get(:@dsn))
        listen_conn.exec('LISTEN que_ha_wakeup')
        while @running
          if @cluster.processing_allowed?(@node)
            processed = tick
            # When idle, block on the socket until a NOTIFY arrives or the short
            # poll timeout elapses. The timeout also covers scheduled jobs and
            # lease expiries even if a notification is lost or delayed.
            listen_conn.wait_for_notify(POLL_INTERVAL_SECONDS) if processed.zero?
          else
            # Standby during a takeover: keep the thread alive and idle, so a
            # later rollback resumes processing without restarting the worker.
            listen_conn.wait_for_notify(POLL_INTERVAL_SECONDS)
          end
        end
      ensure
        listen_conn&.exec('UNLISTEN *')
        listen_conn&.close
      end

      def claim_batch(size)
        @node.with do |c|
          c.transaction do
            c.exec_params(claim_sql, [@node.node_id, @identity, @lease_seconds, size]).to_a
          end
        end
      rescue PG::Error => e
        notify_error(e, nil)
        []
      end

      def claim_sql
        <<~SQL
          WITH candidates AS (
            SELECT global_id
            FROM que_ha.ha_jobs
            WHERE owner_node = $1
              AND queue = 'default'
              AND run_at <= now()
              AND (
                status = 'ready'
                OR (status = 'leased' AND lease_expires <= now())
              )
            ORDER BY priority, run_at, global_id
            LIMIT $4
            FOR UPDATE SKIP LOCKED
          )
          UPDATE que_ha.ha_jobs AS j
          SET status = 'leased',
              leased_by = $2,
              leased_at = now(),
              lease_expires = now() + make_interval(secs => $3),
              attempts = j.attempts + 1
          FROM candidates
          WHERE j.global_id = candidates.global_id
          RETURNING j.*
        SQL
      end

      def process(job)
        global_id = job['global_id']
        fence = job['fence_epoch']
        heartbeat = start_heartbeat(global_id, fence)
        begin
          @handler.call(job, output_writer(job, fence))
        ensure
          heartbeat&.kill
        end
      rescue FencedOut => e
        # A newer owner fenced us out. Leave the row untouched - the new owner is
        # responsible for it. Do not re-queue or write any output.
        notify_error(e, job)
      rescue StandardError => e
        record_failure(job, e)
        notify_error(e, job)
      end

      # Periodically extend the lease for as long as this worker still owns the
      # current fence. If the row's fence moved (a takeover happened) the
      # conditional update matches nothing and we stop renewing.
      def start_heartbeat(global_id, fence)
        Thread.new do
          loop do
            sleep HEARTBEAT_INTERVAL_SECONDS
            break unless renew_lease(global_id, fence)
          end
        end
      end

      def renew_lease(global_id, fence)
        @node.with do |c|
          c.exec_params(
            "UPDATE que_ha.ha_jobs SET lease_expires = now() + make_interval(secs => $3) " \
            'WHERE global_id = $1 AND fence_epoch = $2 AND status = $4',
            [global_id, fence, @lease_seconds, 'leased']
          ).cmd_tuples == 1
        end
      rescue PG::Error
        false
      end

      # The handler writes its business effect through this writer. The output
      # insert and the success flip share one transaction and are both fenced by
      # the epoch captured at claim time, so a deposed owner cannot commit.
      def output_writer(job, fence)
        node = @node
        proc do |detail = {}|
          node.with do |c|
            c.transaction do
              # Fence check: if a takeover re-homed the job, the owner no longer
              # matches and this statement updates nothing; the output insert is
              # then skipped to avoid an effect from a fenced worker.
              flipped = c.exec_params(
                "UPDATE que_ha.ha_jobs SET status = 'succeeded', finished_at = now(), " \
                'last_error = NULL, lease_expires = NULL ' \
                'WHERE global_id = $1 AND status = $2 AND fence_epoch = $3 AND owner_node = $4',
                [job['global_id'], 'leased', fence, node.node_id]
              ).cmd_tuples

              raise FencedOut, "job #{job['global_id']} fenced by newer epoch" if flipped.zero?

              c.exec_params(
                'INSERT INTO que_ha.ha_outputs (global_id, idem_key, detail) ' \
                'VALUES ($1,$2,$3::jsonb) ON CONFLICT (global_id) DO NOTHING',
                [job['global_id'], job['idem_key'], JSON.generate(detail)]
              )
              # Durably note that the peer replica must be moved to succeeded,
              # inside the same transaction so the marker can never be lost.
              TerminalSync.mark_pending(c, job['global_id'])
            end
          end
          # Best-effort cross-database propagation after the local commit; any
          # failure is retried by TerminalSync.reconcile_terminals!.
          TerminalSync.sync_one(@cluster, node, job['global_id'])
        end
      end

      def record_failure(job, error)
        @node.with do |c|
          c.transaction do
            # Only reset a job we still own and that has not already reached a
            # terminal state (the handler may have called the output writer and
            # then raised, in which case the success commit must stand).
            c.exec_params(
              "UPDATE que_ha.ha_jobs SET status = 'ready', last_error = $2, " \
              'leased_by = NULL, lease_expires = NULL, run_at = now() ' \
              "WHERE global_id = $1 AND fence_epoch = $3 AND status = 'leased'",
              [job['global_id'], error.message[0, 500], job['fence_epoch']]
            )
          end
        end
      rescue PG::Error
        # If the failure cannot be recorded, the lease expires and the job is
        # reclaimed - it is never silently dropped.
      end

      def notify_error(error, job)
        return unless @handler.respond_to?(:on_error)

        @handler.on_error(error, job)
      end
    end

    # Raised inside a worker when it has been fenced out by a topology change.
    class FencedOut < StandardError; end
  end
end
