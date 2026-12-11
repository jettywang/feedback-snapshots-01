class ChangePollingOrderToReadyExecutionId < ActiveRecord::Migration[7.1]
  def change
    # Ready and blocked executions are now ordered by the execution row's own
    # id instead of job_id. Job ids come from each database's own sequence, so
    # they do not preserve arrival order across independently sequenced stores
    # when queue data is replicated during a dual-write cutover. The execution
    # row id is assigned where the row lives, so it keeps FIFO order local to
    # each store. Rebuild the covering polling/release indexes to match.
    remove_index :solid_queue_ready_executions, name: "index_solid_queue_poll_all", if_exists: true
    remove_index :solid_queue_ready_executions, name: "index_solid_queue_poll_by_queue", if_exists: true
    add_index :solid_queue_ready_executions, [ :priority, :id ], name: "index_solid_queue_poll_all"
    add_index :solid_queue_ready_executions, [ :queue_name, :priority, :id ], name: "index_solid_queue_poll_by_queue"

    remove_index :solid_queue_blocked_executions, name: "index_solid_queue_blocked_executions_for_release", if_exists: true
    add_index :solid_queue_blocked_executions, [ :concurrency_key, :priority, :id ],
      name: "index_solid_queue_blocked_executions_for_release"
  end
end
