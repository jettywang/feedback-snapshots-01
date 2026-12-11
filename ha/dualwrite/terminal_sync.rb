# frozen_string_literal: true

module Que
  module DualWrite
    # Propagates a job's terminal (succeeded/failed) state from the node that
    # executed it to the peer's replica. This is what makes execution exactly
    # once across the two independent databases: the peer's copy stops being an
    # executable 'ready' row once the owner finishes, so a later takeover can
    # never run it again.
    #
    # The cross-database update cannot share the local transaction, so it is
    # best-effort with a durable pending marker; reconcile_terminals! retries
    # any marker that did not get cleared.
    module TerminalSync
      module_function

      # Record locally (inside the worker's success transaction) that the peer
      # still owes a terminal update for this job.
      def mark_pending(conn, global_id)
        conn.exec_params(
          'INSERT INTO que_ha.ha_pending_terminal (global_id) VALUES ($1) ' \
          'ON CONFLICT (global_id) DO NOTHING',
          [global_id]
        )
      end

      # Best-effort: mirror the terminal row onto the peer, then clear the
      # marker on the source. Returns true when the peer was updated.
      def sync_one(cluster, source, global_id)
        row = source.with { |c| c.exec_params('SELECT * FROM que_ha.ha_jobs WHERE global_id = $1', [global_id]).first }
        return false unless row
        return false unless %w[succeeded failed].include?(row['status'])

        peer = cluster.peer_of(source)
        peer.with do |c|
          c.exec_params(
            "UPDATE que_ha.ha_jobs SET status = $2, finished_at = $3, last_error = $4, " \
            'leased_by = NULL, lease_expires = NULL WHERE global_id = $1',
            [global_id, row['status'], row['finished_at'], row['last_error']]
          )
        end
        source.with do |c|
          c.exec_params('DELETE FROM que_ha.ha_pending_terminal WHERE global_id = $1', [global_id])
        end
        true
      rescue PG::Error
        false
      end

      # Drain all pending terminal markers on every node. Run after a partition
      # or topology change heals, and at steady startup.
      def reconcile_terminals!(cluster)
        synced = 0
        cluster.nodes.each do |node|
          ids = node.with do |c|
            c.exec('SELECT global_id FROM que_ha.ha_pending_terminal ORDER BY global_id').map { |r| r['global_id'] }
          end
          ids.each { |gid| synced += 1 if sync_one(cluster, node, gid) }
        end
        synced
      end
    end
  end
end
