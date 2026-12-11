# frozen_string_literal: true

module RecurringExecutionLedgerTestHelper
  private
    LEDGER_TABLE = :solid_queue_recurring_execution_ledgers

    def with_recurring_execution_ledger
      previous_connects_to = SolidQueue.recurring_execution_ledger_connects_to
      SolidQueue.recurring_execution_ledger_connects_to = { database: { writing: :ledger } }
      SolidQueue::RecurringExecutionLedger.establish_connection(:ledger)
      create_recurring_execution_ledger_table

      yield
    ensure
      SolidQueue::RecurringExecutionLedger.delete_all
      SolidQueue::RecurringExecutionLedger.remove_connection
      SolidQueue.recurring_execution_ledger_connects_to = previous_connects_to
    end

    def create_recurring_execution_ledger_table
      SolidQueue::RecurringExecutionLedger.connection.create_table(LEDGER_TABLE, if_not_exists: true) do |t|
        t.string :task_key, null: false
        t.datetime :run_at, null: false
        t.string :claimant, null: false
        t.timestamps
        t.index [ :task_key, :run_at ], unique: true, name: "index_recurring_execution_ledgers_on_task_key_and_run_at"
      end
    end
end
