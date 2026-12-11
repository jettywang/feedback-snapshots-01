# frozen_string_literal: true

require_relative "config"

module DualWrite
  # Creates the physical schema on both shards.
  #
  # Each shard owns an independent GoodJob-style `jobs` table. A monotonic
  # `change_seq` (a Postgres sequence bumped on every insert and on every
  # conflict update) is the reconciler's durable watermark: it drains rows
  # whose change_seq exceeds the last seen value, so there is no separate
  # journal table and a terminal transition costs a single write. Rows are
  # never copied between shards by a synchronous trigger; the durability copy
  # on the peer shard is best-effort and asynchronous. The new shard also hosts
  # the coordinator's durable decision/outbox tables.
  module Schema
    SHARD_DDL = <<~SQL
      CREATE SEQUENCE IF NOT EXISTS jobs_change_seq_seq;

      CREATE TABLE IF NOT EXISTS jobs (
        id              uuid PRIMARY KEY,
        batch_id        uuid NOT NULL,
        origin          text NOT NULL,
        member_key      text NOT NULL,
        status          text NOT NULL,
        attempt         integer NOT NULL DEFAULT 0,
        error           text,
        terminal        boolean NOT NULL DEFAULT true,
        finished_at     timestamptz,
        -- Monotonic version of the row. Defaults on insert and is bumped on
        -- every conflict update, giving the reconciler an append-style
        -- high-water mark over an otherwise in-place (upserted) table.
        change_seq      bigint NOT NULL DEFAULT nextval('jobs_change_seq_seq'),
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_at      timestamptz NOT NULL DEFAULT now(),
        UNIQUE (origin, batch_id, member_key)
      );

      CREATE INDEX IF NOT EXISTS index_jobs_on_batch ON jobs (batch_id);
      CREATE INDEX IF NOT EXISTS index_jobs_unfinished ON jobs (batch_id) WHERE finished_at IS NULL;
      -- Reconciler drain path: ordered, origin-scoped scan of changed rows.
      CREATE INDEX IF NOT EXISTS index_jobs_change_seq ON jobs (origin, change_seq);
    SQL

    COORDINATOR_DDL = <<~SQL
      -- Folded truth for one member across both shards. The reconciler upserts
      -- here using (attempt, source_seq) ordering so a late retry supersedes an
      -- earlier failure but a stale replay never regresses the truth.
      CREATE TABLE IF NOT EXISTS member_truth (
        batch_id          uuid NOT NULL,
        member_key        text NOT NULL,
        origin            text NOT NULL,
        latest_attempt    integer NOT NULL,
        status            text NOT NULL,
        error             text,
        occurred_at       timestamptz NOT NULL,
        -- The source jobs.change_seq this truth was folded from. Used as the
        -- tie-breaker so a same-attempt re-delivery cannot regress the row.
        source_seq        bigint NOT NULL DEFAULT 0,
        -- False while a retry is scheduled (a 'retrying' event is the latest).
        -- A batch can only be decided when every member row is terminal, which
        -- is what keeps a late success from racing an earlier failure.
        terminal          boolean NOT NULL DEFAULT false,
        PRIMARY KEY (batch_id, member_key)
      );

      -- One row per batch once every member has a terminal truth. This is the
      -- single serialization point that makes the callback exactly-once.
      CREATE TABLE IF NOT EXISTS batch_decisions (
        batch_id          uuid PRIMARY KEY,
        outcome           text NOT NULL,
        expected_members  integer NOT NULL,
        decided_at        timestamptz NOT NULL DEFAULT now(),
        detail_digest     text NOT NULL,
        detail            jsonb NOT NULL
      );

      -- Outbox for the customer-facing webhook. `delivered_at` plus the unique
      -- key give at-least-once transport with idempotent (= exactly once
      -- observed) delivery.
      CREATE TABLE IF NOT EXISTS callback_outbox (
        id            bigserial PRIMARY KEY,
        batch_id      uuid NOT NULL,
        outcome       text NOT NULL,
        detail_digest text NOT NULL,
        payload       jsonb NOT NULL,
        idempotency_key text NOT NULL UNIQUE,
        attempts      integer NOT NULL DEFAULT 0,
        available_at  timestamptz NOT NULL DEFAULT now(),
        delivered_at  timestamptz
      );

      CREATE INDEX IF NOT EXISTS index_outbox_pending
        ON callback_outbox (available_at)
        WHERE delivered_at IS NULL;

      -- Authoritative membership of every batch, written once at enqueue time.
      -- The reconciler compares terminal truth against this manifest to know
      -- when a batch is genuinely complete, rather than guessing from the
      -- events that happened to arrive first.
      CREATE TABLE IF NOT EXISTS batch_manifests (
        batch_id        uuid NOT NULL,
        member_key      text NOT NULL,
        home_shard      text NOT NULL,
        origin          text NOT NULL,
        PRIMARY KEY (batch_id, member_key)
      );

      -- Durable per-shard drain position. The reconciler only reads jobs with
      -- change_seq greater than the stored high-water mark, so a crash/restart
      -- never reprocesses or skips a materialized row version.
      CREATE TABLE IF NOT EXISTS ingest_checkpoints (
        origin          text PRIMARY KEY,
        last_seq        bigint NOT NULL DEFAULT 0,
        updated_at      timestamptz NOT NULL DEFAULT now()
      );
    SQL

    def self.connect(host)
      PG.connect(Config.connection_spec(host))
    end

    def self.create_all
      Config.shards.each do |_name, host|
        conn = connect(host)
        conn.exec(SHARD_DDL)
        conn.close
      end

      coord = connect(Config.shards[Config.coordinator_shard])
      coord.exec(COORDINATOR_DDL)
      coord.close
    end

    def self.drop_all!
      shard_tables = "DROP TABLE IF EXISTS jobs CASCADE; DROP SEQUENCE IF EXISTS jobs_change_seq_seq CASCADE"
      coord_tables = "DROP TABLE IF EXISTS member_truth, batch_decisions, callback_outbox, " \
                     "batch_manifests, ingest_checkpoints CASCADE"

      Config.shards.each do |name, host|
        conn = connect(host)
        conn.exec(shard_tables)
        conn.exec(coord_tables) if name == Config.coordinator_shard
        conn.close
      end
    end
  end
end
