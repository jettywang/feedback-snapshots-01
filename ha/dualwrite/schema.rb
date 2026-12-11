# frozen_string_literal: true

require_relative 'identity'

module Que
  module DualWrite
    # Database schema installed on every node. Both independent Postgres
    # instances run the *same* DDL; only the configured origin_node differs.
    #
    # Tables:
    #   ha_jobs      - replicated job records (global identity + lease/state)
    #   ha_outputs   - idempotent business-output ledger (the "business output")
    #
    # The design keeps the authoritative state in the row itself rather than in
    # an in-process advisory lock or a NOTIFY payload, so a stale/late hint or a
    # worker process that dies cannot cause a second execution.
    module Schema
      module_function

      def ddl(node_id)
        node_id = node_id.to_i
        <<~SQL
          CREATE SCHEMA IF NOT EXISTS que_ha;

          CREATE SEQUENCE IF NOT EXISTS que_ha.ha_jobs_local_seq;

          CREATE TABLE IF NOT EXISTS que_ha.ha_jobs (
            global_id     bigint      NOT NULL PRIMARY KEY,
            origin_node   integer     NOT NULL,
            local_seq     bigint      NOT NULL,
            idem_key      text        NOT NULL,
            job_class     text        NOT NULL,
            args          jsonb       NOT NULL DEFAULT '[]'::jsonb,
            kwargs        jsonb       NOT NULL DEFAULT '{}'::jsonb,
            queue         text        NOT NULL DEFAULT 'default',
            priority      integer     NOT NULL DEFAULT 100,
            run_at        timestamptz NOT NULL DEFAULT now(),
            -- Lifecycle: ready -> leased -> succeeded | failed.
            status        text        NOT NULL DEFAULT 'ready'
                          CHECK (status IN ('ready','leased','succeeded','failed')),
            -- The node that is permitted to process this job. Equals the
            -- origin node until a takeover re-homes it. A worker only claims
            -- rows whose owner_node matches its own node, so two active sides
            -- cannot execute the same logical job concurrently.
            owner_node    integer     NOT NULL,
            -- Monotonic fencing token. Bumped on every takeover so a worker
            -- holding an older lease can be rejected when it writes back.
            fence_epoch   bigint      NOT NULL DEFAULT 1,
            -- Owner of the current lease and when it expires. A second worker
            -- may only take over once the lease is past expires_at.
            leased_by     text,
            leased_at     timestamptz,
            lease_expires timestamptz,
            attempts      integer     NOT NULL DEFAULT 0,
            last_error    text,
            finished_at   timestamptz,
            created_at    timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ha_jobs_origin_local_uniq UNIQUE (origin_node, local_seq),
            CONSTRAINT ha_jobs_idem_uniq UNIQUE (idem_key)
          );

          CREATE INDEX IF NOT EXISTS ha_jobs_poll_idx
            ON que_ha.ha_jobs (queue, priority, run_at, global_id)
            WHERE status IN ('ready','leased');

          -- Mint the node-qualified global id from the local sequence when a
          -- caller omits it (local enqueue). Replicated inserts already carry a
          -- global id and are left untouched.
          CREATE OR REPLACE FUNCTION que_ha.ha_jobs_fill_global_id() RETURNS trigger AS $$
          BEGIN
            IF NEW.local_seq IS NULL THEN
              NEW.local_seq := nextval('que_ha.ha_jobs_local_seq');
            END IF;
            IF NEW.origin_node IS NULL THEN
              NEW.origin_node := #{node_id};
            END IF;
            IF NEW.owner_node IS NULL THEN
              NEW.owner_node := NEW.origin_node;
            END IF;
            IF NEW.global_id IS NULL THEN
              NEW.global_id := #{Identity::SQL_ENCODE.gsub('origin_node', 'NEW.origin_node').gsub('local_seq', 'NEW.local_seq')};
            END IF;
            RETURN NEW;
          END;
          $$ LANGUAGE plpgsql;

          DROP TRIGGER IF EXISTS ha_jobs_fill_global_id ON que_ha.ha_jobs;
          CREATE TRIGGER ha_jobs_fill_global_id
            BEFORE INSERT ON que_ha.ha_jobs
            FOR EACH ROW EXECUTE FUNCTION que_ha.ha_jobs_fill_global_id();

          -- Fast hint channel. NOTIFY is only ever a *wakeup*: it carries the
          -- global id but workers always re-read the authoritative row. A late
          -- hint therefore can never trigger a wrong execution.
          CREATE OR REPLACE FUNCTION que_ha.ha_jobs_notify() RETURNS trigger AS $$
          DECLARE
            payload text;
          BEGIN
            IF TG_OP = 'DELETE' THEN
              RETURN NULL;
            END IF;
            -- Do not wake anyone for work that is not due yet; the poller
            -- picks up scheduled jobs when run_at arrives.
            IF NEW.run_at > now() THEN
              RETURN NULL;
            END IF;
            SELECT row_to_json(t) INTO payload FROM (
              SELECT 'job_available' AS message_type,
                     NEW.queue        AS queue,
                     NEW.priority     AS priority,
                     NEW.global_id    AS global_id,
                     NEW.origin_node  AS origin_node
            ) t;
            PERFORM pg_notify('que_ha_wakeup', payload);
            RETURN NULL;
          END;
          $$ LANGUAGE plpgsql;

          DROP TRIGGER IF EXISTS ha_jobs_notify ON que_ha.ha_jobs;
          CREATE TRIGGER ha_jobs_notify
            AFTER INSERT OR UPDATE OF status, run_at ON que_ha.ha_jobs
            FOR EACH ROW EXECUTE FUNCTION que_ha.ha_jobs_notify();

          -- Idempotent business-output ledger. The unique global_id makes a
          -- duplicated delivery (e.g. a replayed job) collapse to a no-op, so
          -- the *output* count stays correct even under at-least-once delivery.
          CREATE TABLE IF NOT EXISTS que_ha.ha_outputs (
            global_id   bigint      NOT NULL PRIMARY KEY,
            idem_key    text        NOT NULL UNIQUE,
            produced_at timestamptz NOT NULL DEFAULT now(),
            detail      jsonb       NOT NULL DEFAULT '{}'::jsonb
          );

          -- Durable record of a job committed on this node but not yet
          -- confirmed on the peer. Lets the reconciler finish dual-writes
          -- after a partition or failover instead of silently dropping the
          -- second copy.
          CREATE TABLE IF NOT EXISTS que_ha.ha_pending_replication (
            global_id  bigint      NOT NULL PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now()
          );

          -- A job finished on this node whose terminal state still has to be
          -- propagated to the peer. Prevents the peer's replica from remaining
          -- 'ready' and being executed a second time after a takeover.
          CREATE TABLE IF NOT EXISTS que_ha.ha_pending_terminal (
            global_id  bigint      NOT NULL PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now()
          );

          -- Durable fencing epoch for this node. A takeover increments this on
          -- the node that becomes active and stamps every lease it grants, so
          -- writes from a worker on the deposed side carry a stale epoch and
          -- are rejected even if that process is still alive.
          CREATE TABLE IF NOT EXISTS que_ha.ha_cluster_epoch (
            id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
            epoch bigint NOT NULL DEFAULT 1
          );
          INSERT INTO que_ha.ha_cluster_epoch (id, epoch)
          VALUES (1, 1) ON CONFLICT (id) DO NOTHING;

          -- Re-home all unfinished jobs to this node and advance the fence.
          -- Called by the node taking over. Existing in-flight leases are not
          -- force-deleted: they are left to expire, and the bumped epoch makes
          -- any late completion from the old owner impossible to commit.
          CREATE OR REPLACE FUNCTION que_ha.ha_takeover(new_owner integer)
          RETURNS bigint AS $$
          DECLARE
            next_epoch bigint;
          BEGIN
            UPDATE que_ha.ha_cluster_epoch
               SET epoch = epoch + 1
             RETURNING epoch INTO next_epoch;

            UPDATE que_ha.ha_jobs
               SET owner_node = new_owner,
                   fence_epoch = next_epoch
             WHERE status IN ('ready','leased');

            RETURN next_epoch;
          END;
          $$ LANGUAGE plpgsql;
        SQL
      end

      def install!(conn, node_id)
        conn.exec(ddl(node_id))
      end

      def wipe!(conn)
        conn.exec(<<~SQL)
          DROP FUNCTION IF EXISTS que_ha.ha_takeover(integer);
          DROP TABLE IF EXISTS que_ha.ha_cluster_epoch;
          DROP TABLE IF EXISTS que_ha.ha_pending_terminal;
          DROP TABLE IF EXISTS que_ha.ha_pending_replication;
          DROP TABLE IF EXISTS que_ha.ha_outputs;
          DROP TABLE IF EXISTS que_ha.ha_jobs;
          DROP FUNCTION IF EXISTS que_ha.ha_jobs_notify();
          DROP FUNCTION IF EXISTS que_ha.ha_jobs_fill_global_id();
          DROP SEQUENCE IF EXISTS que_ha.ha_jobs_local_seq;
        SQL
      end
    end
  end
end
