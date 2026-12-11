# frozen_string_literal: true

require_relative 'identity'

module Que
  module DualWrite
    # Enqueues jobs into both independent Postgres nodes.
    #
    # Guarantees:
    #   * One global id per logical job (origin embedded in the high bits), so
    #     the same local sequence number on the two nodes can never be confused.
    #   * Idempotent on idem_key: retrying an enqueue (process crash, failover,
    #     duplicate request) returns the same global id instead of a new job.
    #   * The primary commit is durable before we return; the peer copy is
    #     attempted in the same call and, if the peer is unreachable, recorded
    #     as a pending replication for the reconciler rather than lost.
    class Producer
      INSERT_COLUMNS = %w[
        global_id origin_node local_seq owner_node fence_epoch idem_key
        job_class args kwargs queue priority run_at
      ].freeze

      def initialize(cluster)
        @cluster = cluster
      end

      # Enqueue one logical job. Returns the global id.
      def enqueue(job_class:, idem_key:, args: [], kwargs: {}, queue: 'default',
                  priority: 100, run_at: nil, primary: nil)
        node = primary || @cluster.primary_for(idem_key)
        enqueue_on(node, job_class, idem_key, args, kwargs, queue, priority, run_at)
      end

      # Enqueue against a specific originating node.
      def enqueue_on(primary, job_class, idem_key, args, kwargs, queue, priority, run_at)
        # Fast path: already enqueued (retry after a partial failure).
        existing = find_by_idem(primary, idem_key)
        return existing if existing

        row = nil
        primary.with do |c|
          c.transaction do
            row = insert_local(c, job_class, idem_key, args, kwargs, queue, priority, run_at)
            # Durable bookkeeping on the primary that the peer copy is owed.
            c.exec_params(
              'INSERT INTO que_ha.ha_pending_replication (global_id) VALUES ($1) ' \
              'ON CONFLICT (global_id) DO NOTHING',
              [row['global_id']]
            )
          end
        end

        replicate(primary, row)
        row['global_id']
      end

      # Best-effort copy to the peer. The unique constraints make repeated
      # delivery harmless. Returns true when the peer now holds the row and the
      # primary's pending-replication marker is cleared.
      def replicate(primary, row)
        peer = @cluster.peer_of(primary)
        peer.with do |c|
          c.transaction do
            upsert_job(c, row)
          end
        end
        # The peer copy is durable; clear the marker on the node that owed it.
        primary.with do |c|
          c.exec_params(
            'DELETE FROM que_ha.ha_pending_replication WHERE global_id = $1',
            [row['global_id']]
          )
        end
        true
      rescue PG::Error
        false
      end

      # Reconcile every owed peer copy after a partition/failover heals.
      def reconcile_pending!
        replicated = 0
        @cluster.nodes.each do |node|
          node.with do |c|
            c.exec('SELECT global_id FROM que_ha.ha_pending_replication ORDER BY global_id FOR UPDATE')
             .each do |pending|
              row = fetch_global(node, pending['global_id'])
              next unless row

              ok = replicate(node, row)
              replicated += 1 if ok
            end
          end
        end
        replicated
      end

      def find_by_idem(node, idem_key)
        node.with do |c|
          r = c.exec_params(
            'SELECT global_id FROM que_ha.ha_jobs WHERE idem_key = $1',
            [idem_key]
          ).first
          r && r['global_id']
        end
      end

      def fetch_global(node, global_id)
        node.with do |c|
          c.exec_params('SELECT * FROM que_ha.ha_jobs WHERE global_id = $1', [global_id]).first
        end
      end

      private

      def insert_local(conn, job_class, idem_key, args, kwargs, queue, priority, run_at)
        params = [
          job_class, idem_key,
          JSON.generate(args), JSON.generate(kwargs),
          queue, priority, run_at
        ]
        sql = +'INSERT INTO que_ha.ha_jobs ' \
              '(job_class, idem_key, args, kwargs, queue, priority, run_at) ' \
              'VALUES ($1,$2,$3::jsonb,$4::jsonb,$5,$6,COALESCE($7::timestamptz, now())) ' \
              'ON CONFLICT (idem_key) DO UPDATE SET idem_key = EXCLUDED.idem_key ' \
              'RETURNING *'
        conn.exec_params(sql, params).first
      end

      JSONB_DEFAULTS = { 'args' => [], 'kwargs' => {} }.freeze

      def upsert_job(conn, row)
        cols = INSERT_COLUMNS
        values = cols.map do |col|
          JSONB_DEFAULTS.key?(col) ? JSON.generate(row[col].nil? ? JSONB_DEFAULTS[col] : row[col]) : row[col]
        end
        placeholders = cols.each_with_index.map do |col, i|
          JSONB_DEFAULTS.key?(col) ? "$#{i + 1}::jsonb" : "$#{i + 1}"
        end.join(',')
        sql = "INSERT INTO que_ha.ha_jobs (#{cols.join(',')}) " \
              "VALUES (#{placeholders}) ON CONFLICT (global_id) DO NOTHING"
        conn.exec_params(sql, values)
      end
    end
  end
end
