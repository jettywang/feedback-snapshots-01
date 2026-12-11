# This schema defines the shared recurring execution ledger used to guarantee
# that a recurring task's scheduled run starts only once across independent
# queue databases (e.g. during a database cutover). Load it into the database
# referenced by `config.solid_queue.recurring_execution_ledger_connects_to`,
# which must be reachable from every queue database taking part in the
# transition. It is not needed otherwise.

ActiveRecord::Schema[7.1].define(version: 1) do
  create_table "solid_queue_recurring_execution_ledgers", force: :cascade do |t|
    t.string "task_key", null: false
    t.datetime "run_at", null: false
    t.string "claimant", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index [ "task_key", "run_at" ], name: "index_recurring_execution_ledgers_on_task_key_and_run_at", unique: true
  end
end
