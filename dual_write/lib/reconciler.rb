# frozen_string_literal: true

require "digest"
require "json"
require_relative "config"
require_relative "schema"

module DualWrite
  # Turns two independent per-shard job tables into one per-batch decision.
  #
  # Each shard's `jobs.change_seq` is a monotonic version of its rows. The
  # reconciler pages rows whose change_seq exceeds a durable per-shard
  # high-water mark, so:
  #   * Every materialized version is ingested exactly once across restarts.
  #   * A member's truth only moves forward: a higher attempt wins, a stale
  #     replay never regresses it. This resolves "failure receipt, then a late
  #     success" — the retry's higher attempt supersedes the earlier failure.
  #   * A batch is decided exactly once, and only after the manifest's full
  #     membership has terminal truth, so the callback detail matches what the
  #     members actually resolved to.
  class Reconciler
    BATCH_LIMIT = 500

    def initialize
      @shards = Config.shards.transform_values { |host| Schema.connect(host) }
      @coord = @shards[Config.coordinator_shard]
    end

    def close
      @shards.each_value { |conn| conn.close unless conn.finished? }
    end

    # One drain pass over every shard. Returns number of home-origin rows ingested.
    def drain_once
      total = 0
      Config.shards.each_key { |origin| total += ingest_shard(origin) }
      total
    end

    # Decide every batch that is now complete. Returns decided batch_ids.
    def decide_ready_batches
      candidate_batches.filter_map { |batch_id| batch_id if decide_batch(batch_id) }
    end

    # Convenience loop used by the long-running worker.
    def run_once
      { drained: drain_once, decided: decide_ready_batches }
    end

    private

    def ingest_shard(origin)
      conn = @shards[origin]
      count = 0

      ensure_checkpoint(origin)
      last_seq = read_checkpoint(origin)

      loop do
        rows = conn.exec_params(
          <<~SQL,
            SELECT change_seq, batch_id, member_key, origin, attempt, status, error, terminal
            FROM jobs
            WHERE change_seq > $1 AND origin = $2
            ORDER BY change_seq ASC
            LIMIT $3
          SQL
          [last_seq, origin.to_s, BATCH_LIMIT]
        ).to_a
        break if rows.empty?

        @coord.transaction do |c|
          rows.each { |row| fold_row(c, row) }
          max_seq = rows.map { |r| r["change_seq"].to_i }.max
          advance_checkpoint(c, origin, max_seq)
        end

        last_seq = rows.last["change_seq"].to_i
        count += rows.size
        break if rows.size < BATCH_LIMIT
      end

      count
    end

    # Fold one materialized job version into member_truth. The ON CONFLICT
    # clause accepts only a strictly newer attempt (or, on the same attempt, the
    # later change_seq), so duplicate deliveries and out-of-order replays
    # converge to a single, monotonically advancing truth.
    def fold_row(c, row)
      terminal = row["terminal"] == true || row["terminal"] == "t"
      change_seq = row["change_seq"].to_i
      c.exec_params(
        <<~SQL,
          INSERT INTO member_truth (batch_id, member_key, origin, latest_attempt, status, error, occurred_at, terminal, source_seq)
          VALUES ($1, $2, $3, $4, $5, $6, now(), $7, $8)
          ON CONFLICT (batch_id, member_key) DO UPDATE
            SET latest_attempt = EXCLUDED.latest_attempt,
                status         = EXCLUDED.status,
                error          = EXCLUDED.error,
                occurred_at    = EXCLUDED.occurred_at,
                origin         = EXCLUDED.origin,
                terminal       = EXCLUDED.terminal,
                source_seq     = EXCLUDED.source_seq
            WHERE (EXCLUDED.latest_attempt, EXCLUDED.source_seq)
                > (member_truth.latest_attempt, member_truth.source_seq)
        SQL
        [
          row["batch_id"], row["member_key"], row["origin"],
          row["attempt"].to_i, row["status"], row["error"], terminal, change_seq,
        ]
      )
    end

    def candidate_batches
      # Candidate only when every manifest member has a terminal truth row.
      # A member awaiting a retry keeps the whole batch out of this set.
      @coord.exec(
        <<~SQL
          SELECT m.batch_id
          FROM batch_manifests m
          GROUP BY m.batch_id
          HAVING count(*) = (
                 SELECT count(*)
                 FROM member_truth t
                 WHERE t.batch_id = m.batch_id AND t.terminal = true
               )
             AND NOT EXISTS (
                   SELECT 1 FROM batch_decisions d WHERE d.batch_id = m.batch_id
                 )
        SQL
      ).column_values(0)
    end

    # Returns true if a decision row was created by this call (exactly-once).
    def decide_batch(batch_id)
      detail = build_detail(batch_id)
      return false unless detail

      outcome = detail[:members].any? { |m| m[:status] == "failed" } ? "failure" : "success"
      digest = digest_detail(detail)
      inserted = false

      @coord.transaction do |c|
        result = c.exec_params(
          <<~SQL,
            INSERT INTO batch_decisions (batch_id, outcome, expected_members, detail_digest, detail)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (batch_id) DO NOTHING
            RETURNING batch_id
          SQL
          [batch_id, outcome, detail[:members].size, digest, JSON.generate(detail)]
        )
        inserted = !result.ntuples.zero?
        enqueue_outbox(c, batch_id, outcome, digest, detail) if inserted
      end

      inserted
    end

    def build_detail(batch_id)
      expected = @coord.exec_params(
        "SELECT member_key FROM batch_manifests WHERE batch_id = $1 ORDER BY member_key",
        [batch_id]
      ).column_values(0)

      truth = @coord.exec_params(
        <<~SQL,
          SELECT member_key, origin, latest_attempt, status, error, occurred_at, terminal
          FROM member_truth WHERE batch_id = $1
        SQL
        [batch_id]
      ).to_a.each_with_object({}) { |row, hash| hash[row["member_key"]] = row }

      return nil unless expected.all? { |key| truth.key?(key) }
      return nil unless expected.all? { |key| %w[true t].include?(truth[key]["terminal"].to_s) }

      members = expected.map do |key|
        row = truth[key]
        {
          member_key: key,
          origin: row["origin"],
          attempt: row["latest_attempt"].to_i,
          status: row["status"],
          error: row["error"],
          occurred_at: row["occurred_at"],
        }
      end

      { batch_id: batch_id, members: members }
    end

    def digest_detail(detail)
      canonical = JSON.generate(detail[:members].map { |m| m.slice(:member_key, :origin, :attempt, :status) })
      Digest::SHA256.hexdigest(canonical)
    end

    def enqueue_outbox(c, batch_id, outcome, digest, detail)
      idempotency_key = "batch:#{batch_id}:#{digest}"
      c.exec_params(
        <<~SQL,
          INSERT INTO callback_outbox (batch_id, outcome, detail_digest, payload, idempotency_key)
          VALUES ($1, $2, $3, $4, $5)
          ON CONFLICT (idempotency_key) DO NOTHING
        SQL
        [batch_id, outcome, digest, JSON.generate(detail), idempotency_key]
      )
    end

    def ensure_checkpoint(origin)
      @coord.exec_params(
        "INSERT INTO ingest_checkpoints (origin, last_seq) VALUES ($1, 0) ON CONFLICT (origin) DO NOTHING",
        [origin.to_s]
      )
    end

    def read_checkpoint(origin)
      @coord.exec_params(
        "SELECT last_seq FROM ingest_checkpoints WHERE origin = $1",
        [origin.to_s]
      ).column_values(0).first.to_i
    end

    def advance_checkpoint(c, origin, seq)
      c.exec_params(
        <<~SQL,
          UPDATE ingest_checkpoints
          SET last_seq = $2, updated_at = now()
          WHERE origin = $1 AND $2 > last_seq
        SQL
        [origin.to_s, seq]
      )
    end
  end
end
