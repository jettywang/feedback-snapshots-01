# frozen_string_literal: true

require_relative 'identity'

module Que
  module DualWrite
    # Read-only, cross-node view of where every job stands. This is the
    # "pending items have a queryable state after takeover" requirement: nothing
    # is deleted or hidden during a topology change.
    module Status
      module_function

      def job_on(node, global_id)
        node.with do |c|
          c.exec_params(
            'SELECT global_id, origin_node, local_seq, owner_node, fence_epoch, idem_key, ' \
            'job_class, status, leased_by, attempts, run_at, lease_expires, finished_at, last_error ' \
            'FROM que_ha.ha_jobs WHERE global_id = $1',
            [global_id]
          ).first
        end
      end

      def jobs_on(node, status: nil)
        node.with do |c|
          if status
            c.exec_params(
              'SELECT * FROM que_ha.ha_jobs WHERE status = $1 ORDER BY priority, run_at, global_id',
              [status]
            ).to_a
          else
            c.exec('SELECT * FROM que_ha.ha_jobs ORDER BY priority, run_at, global_id').to_a
          end
        end
      end

      # Outstanding (not yet finished) jobs visible on a node.
      def pending_on(node)
        node.with do |c|
          c.exec(
            "SELECT * FROM que_ha.ha_jobs WHERE status IN ('ready','leased') " \
            'ORDER BY priority, run_at, global_id'
          ).to_a
        end
      end

      def output_count(node)
        node.with { |c| c.exec('SELECT count(*) AS n FROM que_ha.ha_outputs').first['n'] }
      end

      def pending_replication(node)
        node.with { |c| c.exec('SELECT count(*) AS n FROM que_ha.ha_pending_replication').first['n'] }
      end

      # Combined per-status counts from both nodes for a fleet-wide summary.
      def summary(cluster)
        cluster.nodes.each_with_object({}) do |node, acc|
          rows = node.with { |c| c.exec('SELECT status, count(*) AS n FROM que_ha.ha_jobs GROUP BY status').to_a }
          acc[node.name] = {
            'node_id' => node.node_id,
            'jobs' => rows.each_with_object(Hash.new(0)) { |r, h| h[r['status']] = r['n'] },
            'outputs' => output_count(node),
            'pending_replication' => pending_replication(node),
          }
        end
      end

      def describe(job)
        return nil unless job

        gid = job['global_id']
        job.merge(
          'global_id' => gid,
          'origin_node' => Identity.origin_of(gid),
          'local_seq' => Identity.local_of(gid)
        )
      end
    end
  end
end
