# typed: true
# frozen_string_literal: true

module GoodJob
  # A compact, durable record that a business item (an Active Job ID) reached a
  # terminal state.
  #
  # Fine-grained +good_jobs+ and +good_job_executions+ rows are routinely
  # destroyed by {GoodJob.cleanup_preserved_jobs}. Once they are gone, the
  # database has no way to tell "finished, then cleaned up" apart from "never
  # executed", so a late or replayed enqueue can run the same job a second time.
  #
  # A terminal receipt is written exactly when the last full record of a
  # terminal job is removed (either by cleanup or by a non-preserving
  # execution), so that terminal state survives the cleanup of the detail rows.
  # Receipts are intentionally tiny, keyed by business ID (the Active Job ID),
  # and are themselves reclaimed after a bounded retention period.
  #
  # This model is a progressive enhancement: when its table has not been
  # migrated yet, all of its methods become no-ops.
  class TerminalReceipt < BaseRecord
    self.table_name = 'good_job_terminal_receipts'
    self.implicit_order_column = 'created_at'

    SUCCEEDED = 0
    DISCARDED = 1
    STATES = { succeeded: SUCCEEDED, discarded: DISCARDED }.freeze
    STATE_NAMES = STATES.invert.freeze

    scope :succeeded, -> { where(state: SUCCEEDED) }
    scope :discarded, -> { where(state: DISCARDED) }

    class << self
      # Whether the terminal receipts table has been migrated.
      # @return [Boolean]
      def migrated?
        return @_migrated if defined?(@_migrated)

        @_migrated = connection_pool.with_connection { |connection| connection.table_exists?(table_name) }
      end

      def reset_column_information
        remove_instance_variable(:@_migrated) if defined?(@_migrated)
        super
      end

      # Whether a business item already succeeded and its detail records have
      # since been cleaned up. Such an item must not be performed again when a
      # late or replayed enqueue arrives.
      # This runs on the enqueue hot path, so it issues a single lightweight query.
      # @param active_job_id [String]
      # @return [Boolean]
      def succeeded?(active_job_id)
        return false if active_job_id.blank? || !migrated?

        sql = "SELECT 1 FROM #{quoted_table_name} WHERE active_job_id = $1 AND state = $2 LIMIT 1"
        binds = [
          ActiveRecord::Relation::QueryAttribute.new("active_job_id", active_job_id, ActiveRecord::Type::String.new),
          ActiveRecord::Relation::QueryAttribute.new("state", SUCCEEDED, ActiveRecord::Type::Integer.new),
        ]
        value = connection_pool.with_connection do |connection|
          connection.select_value(sql, "GoodJob terminal receipt check", binds)
        end
        !value.nil?
      end

      # Which of the given business IDs already have a successful terminal record.
      # @param active_job_ids [Array<String>]
      # @return [Array<String>]
      def succeeded_ids(active_job_ids)
        return [] unless migrated?

        ids = Array(active_job_ids).compact.uniq
        return [] if ids.empty?

        succeeded.where(active_job_id: ids).pluck(:active_job_id)
      end

      # Records terminal state for several business items at once.
      # Existing receipts are left untouched so that their recorded-at time
      # (which drives retention) does not move backwards.
      # @param rows [Array<Hash>] each with +:active_job_id+, +:state+, +:finished_at+, optionally +:job_class+
      # @return [Integer] number of receipts inserted
      def record_all!(rows)
        return 0 unless migrated?

        now = Time.current
        attributes = rows.filter_map do |row|
          active_job_id = row[:active_job_id].presence
          next unless active_job_id

          {
            active_job_id: active_job_id,
            job_class: row[:job_class],
            state: STATES.fetch(row[:state]),
            finished_at: row[:finished_at] || now,
            created_at: now,
            updated_at: now,
          }
        end
        return 0 if attributes.empty?

        result = insert_all(attributes, unique_by: :active_job_id)
        result.respond_to?(:length) ? result.length : attributes.length
      rescue ActiveRecord::StatementInvalid, ActiveRecord::RecordNotUnique, ArgumentError
        # A partially-migrated schema must never turn a successful cleanup into an error.
        0
      end

      # Removes the terminal record for a business item, for example when a job
      # is intentionally retried and becomes unfinished again.
      # @param active_job_id [String]
      # @return [Integer]
      def remove!(active_job_id)
        return 0 if active_job_id.blank? || !migrated?

        where(active_job_id: active_job_id).delete_all
      end

      # Reclaims receipts that are past their retention period, then caps the
      # total number by removing the oldest extras. This keeps the extra
      # terminal metadata bounded after a handoff.
      # @return [Integer] number of receipts removed
      def prune!(now: Time.current)
        return 0 unless migrated?

        removed = 0
        retention = GoodJob.configuration.terminal_receipt_retention_seconds
        if retention
          removed += where(arel_table['finished_at'].lt(now - retention)).delete_all
        end

        max = GoodJob.configuration.max_terminal_receipts
        if max && max.positive?
          total = unscoped.count
          if total > max
            excess_ids = unscoped.order(finished_at: :asc, id: :asc).limit(total - max).pluck(:id)
            removed += unscoped.where(id: excess_ids).delete_all if excess_ids.any?
          end
        end

        removed
      end
    end

    # @return [Symbol, nil] +:succeeded+ or +:discarded+
    def state
      STATE_NAMES[read_attribute(:state)]
    end

    def state=(value)
      write_attribute(:state, value.is_a?(Symbol) ? STATES.fetch(value) : value)
    end

    def succeeded?
      state == :succeeded
    end

    def discarded?
      state == :discarded
    end
  end
end

ActiveSupport.run_load_hooks(:good_job_terminal_receipt, GoodJob::TerminalReceipt)
