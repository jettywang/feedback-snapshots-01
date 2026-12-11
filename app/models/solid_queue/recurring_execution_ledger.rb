# frozen_string_literal: true

module SolidQueue
  # Shared ledger recording which recurring task runs have already started,
  # keyed by their business due time. When two independent queue databases are
  # live at once—typically while cutting over from an old database to a new
  # one—both can hold a copy of the same scheduled job. The first copy to
  # start claims the run here; every other copy finishes without performing,
  # so the customer-visible work still happens exactly once per due time.
  #
  # Only jobs enqueued by a recurring task consult the ledger. Jobs enqueued
  # manually, even with the same class and arguments, never touch it and
  # always run independently.
  #
  # The ledger lives in its own database, reachable from every queue database
  # involved in the transition, configured via:
  #   config.solid_queue.recurring_execution_ledger_connects_to = { database: { writing: :ledger } }
  class RecurringExecutionLedger < ActiveRecord::Base
    # `connects_to` is reserved for ActiveRecord::Base and abstract classes,
    # so resolve the configured database key (or spec) directly instead.
    if SolidQueue.recurring_execution_ledger_connects_to
      establish_connection SolidQueue.recurring_execution_ledger_connects_to.fetch(:database).fetch(:writing)
    end

    class << self
      def configured?
        SolidQueue.recurring_execution_ledger_connects_to.present?
      end

      # Whether +claimant+ may start the given run: true when it just recorded
      # the claim, or when it had recorded it before—e.g. its worker crashed
      # after claiming and the same job was recovered and claimed again.
      def claim?(task_key, run_at, claimant:)
        return true unless configured?

        insert_claim(task_key, run_at, claimant) || claimant_for(task_key, run_at) == claimant
      end

      def clear_in_batches(older_than: 1.day, batch_size: 500)
        loop do
          records_deleted = where(created_at: ...older_than.ago).order(:id).limit(batch_size).delete_all
          break if records_deleted == 0
        end
      end

      private
        def insert_claim(task_key, run_at, claimant)
          attributes = { task_key: task_key, run_at: normalize_run_at(run_at), claimant: claimant }

          if supports_insert_conflict_target?
            # PostgreSQL fails and aborts the current transaction when it hits a duplicate key conflict
            # during two concurrent INSERTs for the same value of an unique index. We need to explicitly
            # indicate unique_by to ignore duplicate rows by this value when inserting
            insert(attributes, unique_by: [ :task_key, :run_at ]).any?
          else
            !!create!(attributes)
          end
        rescue ActiveRecord::RecordNotUnique
          false
        end

        def claimant_for(task_key, run_at)
          where(task_key: task_key, run_at: normalize_run_at(run_at)).pick(:claimant)
        end

        # Cron schedules fire on whole seconds, so truncate to make the
        # business due time comparable across databases and adapters.
        def normalize_run_at(run_at)
          run_at.utc.change(usec: 0)
        end

        def supports_insert_conflict_target?
          connection_pool.with_connection do |connection|
            connection.supports_insert_conflict_target?
          end
        end
    end
  end
end
