# frozen_string_literal: true

class AddBatchMembersToSolidQueue < ActiveRecord::Migration[7.1]
  def change
    add_column :solid_queue_batches, :batch_key, :string, if_not_exists: true
    add_index :solid_queue_batches, :batch_key, unique: true, if_not_exists: true

    create_table :solid_queue_batch_members, if_not_exists: true do |t|
      t.bigint :batch_id, null: false
      t.string :member_key, null: false
      t.integer :member_no
      t.string :state, default: "pending", null: false
      t.bigint :job_id
      t.datetime :created_at, null: false
      t.datetime :updated_at, null: false

      t.index [ :batch_id, :member_key ], unique: true
      t.index [ :batch_id, :member_no ], unique: true
      t.index [ :batch_id, :state ]
      t.foreign_key :solid_queue_batches, column: :batch_id, on_delete: :cascade
      t.foreign_key :solid_queue_jobs, column: :job_id, on_delete: :nullify
    end
  end
end
