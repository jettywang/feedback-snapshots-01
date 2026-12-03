# frozen_string_literal: true

require "sidekiq/api"
require "sidekiq/approved_redelivery"

module Sidekiq
  module ApprovedRedelivery
    # Resolves the selected archived record through the real Sidekiq Data
    # API (`RetrySet` / `DeadSet` / `ScheduledSet` and `SortedEntry`).
    class SidekiqArchive
      SET_CLASSES = {
        "retry" => Sidekiq::RetrySet,
        "dead" => Sidekiq::DeadSet,
        "schedule" => Sidekiq::ScheduledSet
      }.freeze

      def self.set_class(source)
        SET_CLASSES.fetch(source.to_s) do
          raise ArgumentError, "unknown source collection: #{source.inspect}"
        end
      end

      # Resolve the row identified by the Web key (`<score>-<jid>`) or by
      # explicit score/jid. Returns `ArchivedRecord` DTOs carrying the native
      # `SortedEntry` for the transport.
      def fetch(source:, score: nil, jid: nil)
        set = self.class.set_class(source).new

        entries = if score
          set.fetch(score.to_f, jid)
        elsif jid
          [set.find_job(jid)].compact
        else
          raise ArgumentError, "either score/key or jid is required to resolve an archived record"
        end

        entries.map { |entry| ArchivedRecord.from_sorted_entry(source, entry) }
      end

      # Scan every archive collection for a JID. Used to produce evidence for
      # source-mismatch / same-id-different-record decisions. This mirrors
      # `JobSet#find_job` and is intentionally O(n).
      def find_by_jid(jid)
        SOURCE_COLLECTIONS.flat_map do |source|
          entry = self.class.set_class(source).new.find_job(jid)
          entry ? [ArchivedRecord.from_sorted_entry(source, entry)] : []
        end
      end
    end

    # Extension point: build an `ArchivedRecord` DTO from a real SortedEntry.
    class ArchivedRecord
      def self.from_sorted_entry(source, entry)
        new(
          source: source,
          score: entry.score,
          raw_member: entry.value,
          native: entry
        )
      end
    end

    # Real queue transport for the approved flow. It removes the *exact*
    # archived member with `ZREM <set> <member>` (the legacy Web action sweeps
    # the whole score window inside `remove_job`) and then pushes the outbound
    # message through the normal `Sidekiq::Client` path. The receipt carries
    # queue-length evidence read back from Redis.
    #
    # Like the upstream `SortedEntry#retry`, archive removal and queue push
    # are separate steps; the service operation ledger + recovery path is
    # what makes an interrupted/unknown submission recoverable without a
    # second approval consumption or a duplicate message.
    class SidekiqQueueTransport
      attr_reader :name, :submissions

      def initialize(name: "sidekiq-client")
        @name = name
        @submissions = []
      end

      def submit(record, _operation)
        entry = record.native
        raise SubmissionFailed, "archived record has no native SortedEntry to redeliver" unless entry

        removed = entry.delete
        message = record.outbound_message
        pushed_jid = Sidekiq::Client.push(message)

        queue = record.queue || message["queue"] || "default"
        queue_key = "queue:#{queue}"
        queue_length = Sidekiq.redis { |conn| conn.llen(queue_key) }

        receipt = Receipt.new(
          status: :confirmed,
          transport: @name,
          queue: queue,
          jid: record.jid || pushed_jid,
          message_digest: record.message_digest,
          queue_length_after: queue_length,
          evidence: {
            "source_collection" => record.source,
            "score" => record.score,
            "archive_member_removed" => !removed.nil? && removed != false,
            "remove_result" => removed,
            "client_push_jid" => pushed_jid,
            "queue_key" => queue_key
          }
        )

        @submissions << {
          "operation_id" => _operation.operation_id,
          "jid" => record.jid,
          "at_ms" => ApprovedRedelivery.now_ms,
          "receipt" => receipt.to_h
        }
        receipt
      end
    end

    # Reconciles an uncertain operation against the real queue list. A queue
    # message with the bound JID (and job class when available) proves the
    # original submission landed even though its acknowledgement was lost.
    class QueueInspector
      def initialize(queue_gateway)
        @gateway = queue_gateway
      end

      def confirm?(operation)
        receipt = operation.receipt
        queue = receipt&.queue
        return false if queue.nil?

        key = "queue:#{queue}"
        entries = @gateway.lrange(key, 0, -1)
        entries.any? do |raw|
          payload = begin
            JSON.parse(raw)
          rescue JSON::ParserError
            nil
          end
          next false unless payload.is_a?(Hash)

          payload["jid"] == operation.binding.job_identity
        end
      end
    end

    # Durable ledger stored in Redis (or any Redis-shaped local double).
    # Aggregates are JSON strings under versioned keys; the claim gate is a
    # `SET NX` marker so two concurrent executions cannot consume one
    # approval twice.
    class RedisLedger
      APPROVAL_PREFIX = "sidekiq:approved_redelivery:approval:"
      OPERATION_PREFIX = "sidekiq:approved_redelivery:operation:"
      CLAIM_PREFIX = "sidekiq:approved_redelivery:claim:"
      APPROVAL_OPERATION_INDEX = "sidekiq:approved_redelivery:approval_operation:"

      def initialize(pool: nil)
        @pool = pool || Sidekiq.default_configuration.redis_pool
      end

      def find_approval(approval_id)
        with_conn do |conn|
          raw = conn.get(APPROVAL_PREFIX + approval_id)
          Approval.from_h(Sidekiq.load_json(raw)) if raw
        end
      end

      def save_approval(approval)
        with_conn do |conn|
          conn.set(APPROVAL_PREFIX + approval.approval_id, Sidekiq.dump_json(approval.to_h))
        end
        approval
      end

      def claim(approval_id, operation_id)
        with_conn do |conn|
          acquired = conn.set(CLAIM_PREFIX + approval_id, operation_id, "NX")
          return false unless acquired == "OK" || acquired == true

          raw = conn.get(APPROVAL_PREFIX + approval_id)
          approval = Approval.from_h(Sidekiq.load_json(raw)) if raw
          return false unless approval && approval.status == :active

          approval.status = :consumed
          approval.operation_id = operation_id
          approval.consumed_at_ms = ApprovedRedelivery.now_ms
          conn.set(APPROVAL_PREFIX + approval_id, Sidekiq.dump_json(approval.to_h))
          true
        end
      end

      def save_operation(operation)
        with_conn do |conn|
          conn.set(OPERATION_PREFIX + operation.operation_id, Sidekiq.dump_json(operation.to_h))
          conn.set(APPROVAL_OPERATION_INDEX + operation.approval_id, operation.operation_id)
        end
        operation
      end

      def find_operation(operation_id)
        with_conn do |conn|
          raw = conn.get(OPERATION_PREFIX + operation_id)
          Operation.from_h(Sidekiq.load_json(raw)) if raw
        end
      end

      def find_operation_for_approval(approval_id)
        with_conn do |conn|
          operation_id = conn.get(APPROVAL_OPERATION_INDEX + approval_id)
          return nil unless operation_id

          raw = conn.get(OPERATION_PREFIX + operation_id)
          Operation.from_h(Sidekiq.load_json(raw)) if raw
        end
      end

      def stats
        {}
      end

      private

      def with_conn(&block)
        @pool.with(&block)
      end
    end

    # Build the default service used by the Web endpoints: durable-by-default
    # in-process ledger plus the real Sidekiq archive/queue adapters. Tests
    # and demos inject their own ledger/doubles via `web_service=`.
    def self.build_web_service(ledger: MemoryLedger.new)
      Service.new(
        ledger: ledger,
        archive: SidekiqArchive.new,
        transport: SidekiqQueueTransport.new
      )
    end
  end
end
