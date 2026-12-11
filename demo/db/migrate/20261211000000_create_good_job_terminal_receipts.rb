# frozen_string_literal: true

class CreateGoodJobTerminalReceipts < ActiveRecord::Migration[8.0]
  def up
    return if connection.table_exists?(:good_job_terminal_receipts)

    create_table :good_job_terminal_receipts, id: :uuid do |t|
      t.timestamps

      t.uuid :active_job_id, null: false
      t.text :job_class
      t.integer :state, limit: 2, null: false
      t.datetime :finished_at, null: false

      t.index :active_job_id, unique: true
      t.index :created_at, name: :index_good_job_terminal_receipts_on_created_at
    end
  end

  def down
    drop_table :good_job_terminal_receipts, if_exists: true
  end
end
