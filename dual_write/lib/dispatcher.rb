# frozen_string_literal: true

require "json"
require "time"
require_relative "config"
require_relative "schema"

module DualWrite
  # Delivers outbox callbacks to the customer endpoint.
  #
  # Transport is at-least-once (a crash after the HTTP call but before marking
  # delivered retries), but every message carries a stable idempotency_key and
  # rows are claimed with SELECT ... FOR UPDATE SKIP LOCKED, so concurrent
  # dispatchers can never send the same row twice and the customer observes
  # exactly one terminal callback per batch.
  class Dispatcher
    BACKOFF_SECONDS = [1, 2, 5].freeze

    def initialize(sink)
      @coord = Schema.connect(Config.shards[Config.coordinator_shard])
      @sink = sink
    end

    def close
      @coord.close unless @coord.finished?
    end

    # Claim and deliver due callbacks. Returns number successfully delivered.
    def deliver_once(limit = 100)
      delivered = 0
      @coord.transaction do |c|
        rows = c.exec_params(
          <<~SQL,
            SELECT id, batch_id, outcome, payload, idempotency_key, attempts
            FROM callback_outbox
            WHERE delivered_at IS NULL AND available_at <= now()
            ORDER BY id
            LIMIT $1
            FOR UPDATE SKIP LOCKED
          SQL
          [limit]
        ).to_a

        rows.each do |row|
          begin
            @sink.deliver(
              idempotency_key: row["idempotency_key"],
              batch_id: row["batch_id"],
              outcome: row["outcome"],
              payload: JSON.parse(row["payload"]),
            )
            c.exec_params(
              "UPDATE callback_outbox SET delivered_at = now(), attempts = attempts + 1 WHERE id = $1",
              [row["id"]]
            )
            delivered += 1
          rescue => e
            schedule_retry(c, row, e)
          end
        end
      end
      delivered
    end

    private

    def schedule_retry(c, row, error)
      attempts = row["attempts"].to_i + 1
      backoff = BACKOFF_SECONDS.fetch([attempts - 1, BACKOFF_SECONDS.size - 1].min, 5)
      c.exec_params(
        <<~SQL,
          UPDATE callback_outbox
          SET attempts = $2, available_at = now() + ($3 || ' seconds')::interval
          WHERE id = $1
        SQL
        [row["id"], attempts, backoff.to_s]
      )
      warn "[dual_write] callback #{row['idempotency_key']} failed (#{error.class}: #{error.message}); retry in #{backoff}s"
    end
  end

  # In-memory customer endpoint that records exactly what the customer
  # received and enforces idempotency on its side as defense in depth.
  class RecordingSink
    attr_reader :received

    def initialize
      @mutex = Mutex.new
      @seen = {}
      @received = []
    end

    def deliver(idempotency_key:, batch_id:, outcome:, payload:)
      @mutex.synchronize do
        return :duplicate if @seen.key?(idempotency_key)

        @seen[idempotency_key] = true
        @received << {
          idempotency_key: idempotency_key,
          batch_id: batch_id,
          outcome: outcome,
          payload: payload,
          at: Time.now.utc.iso8601,
        }
        :ok
      end
    end

    def keys_for(batch_id)
      @mutex.synchronize { @received.select { |r| r[:batch_id] == batch_id }.map { |r| r[:idempotency_key] } }
    end
  end
end
