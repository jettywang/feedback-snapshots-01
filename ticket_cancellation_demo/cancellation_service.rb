# frozen_string_literal: true

require "json"
require "time"
require_relative "models"

module TicketCancellation
  # 批准项 -> 插件依赖动作的固定映射（关联类型决定前置/后置，批准决定本次是否启用）
  APPROVAL_MAP = {
    purge_exclusive_attachments: { association: :attachments,   action: :delete  }, # one_to_many -> before_destroy
    unlink_shared_tags:          { association: :tags,         action: :nullify }, # many_to_many -> before_destroy
    purge_exclusive_intake:      { association: :intake_email, action: :destroy }  # one_to_one  -> before_destroy（来件自身前置+后置钩子完整执行）
  }.freeze

  class CancellationService
    # 幂等键命中已存在回执时抛出；不产生任何业务销毁 SQL
    class DuplicateSubmission < StandardError
      attr_reader :receipt

      def initialize(receipt)
        @receipt = receipt
        super("duplicate cancellation submission: #{receipt[:idempotency_key]}")
      end
    end

    # main_db: 业务库（mock，注销事务在此发生）
    # audit_db: 保全库（独立 mock，回执 SQL 与业务事务物理隔离，业务回滚不影响回执留痕）
    def initialize(domain, main_db, audit_db)
      @domain = domain
      @main_db = main_db
      @audit_db = audit_db
      @receipts = {}
      @receipt_seq = 5000
      @domain.Receipt.dataset = audit_db[:cancellation_receipts]
    end

    # 只读访问底层 SQL 数组（Sequel::Mock::Database#sqls 会清空缓存，不能用于切片）
    def main_sql
      @main_db.instance_variable_get(:@sqls)
    end

    def audit_sql
      @audit_db.instance_variable_get(:@sqls)
    end

    # 返回 [receipt, outcome]；outcome 为 :committed / :rolled_back / :duplicate
    def call(ticket_id:, idempotency_key:, approved:, note: nil)
      existing = find_receipt(idempotency_key)
      if existing
        TicketCancellation.recorder = HookRecorder.new
        TicketCancellation.recorder.record("duplicate submission suppressed: #{idempotency_key}")
        return [existing, :duplicate]
      end

      receipt_id = next_receipt_id
      insert_receipt(
        id: receipt_id,
        ticket_id: ticket_id,
        idempotency_key: idempotency_key,
        approved_actions: encode(approved),
        hook_order: encode([]),
        sql_stream: encode([]),
        state: "attempted",
        note: note,
        created_at: Time.now.utc.iso8601
      )

      TicketCancellation.recorder = HookRecorder.new
      operation_class = build_operation_class(approved)
      ticket = load_ticket(operation_class, ticket_id)

      sql_at_start = main_sql.size
      outcome =
        begin
          ticket.destroy
          :committed
        rescue PostHookFailure => e
          @last_error = e
          :rolled_back
        end

      stream = main_sql[sql_at_start..]
      fields = {
        hook_order: encode(TicketCancellation.recorder.to_a),
        sql_stream: encode(stream)
      }
      if outcome == :committed
        update_receipt(receipt_id, **fields, state: "effective", note: note)
      else
        update_receipt(receipt_id,
                       **fields,
                       state: "rolled_back",
                       note: [note, "error: #{@last_error.message}"].compact.join("; "))
      end

      [find_receipt(idempotency_key), outcome]
    end

    private

    # 为当次注销构造一次性子类，并只挂载本次批准的依赖动作。
    # 同时包装插件将要调用的 dataset/remove_all 方法，让“插件实际执行了什么”
    # 与模型钩子一起进入同一份顺序记录。
    def build_operation_class(approved)
      operation = Class.new(@domain.Ticket)
      operation.plugin :association_dependencies
      approved.each do |approval_name|
        spec = APPROVAL_MAP.fetch(approval_name) do
          raise KeyError, "unknown approval: #{approval_name.inspect}"
        end
        operation.add_association_dependencies(spec[:association] => spec[:action])
        instrument_dependency(operation, spec[:association], spec[:action])
      end
      operation
    end

    def instrument_dependency(operation, association, action)
      case action
      when :nullify
        method_name = "remove_all_#{association}"
        operation.define_method(method_name) do |*args, &block|
          TicketCancellation.recorder&.record(
            "dependency[#{association}]:nullify -> #{method_name} (unlink join rows by relation key)"
          )
          super(*args, &block)
        end
      else
        dataset_method = "#{association}_dataset"
        operation.define_method(dataset_method) do |*args, &block|
          ds = super(*args, &block)
          TicketCancellation.recorder&.record(
            "dependency[#{association}]:##{action} via #{dataset_method}"
          )
          ds
        end
      end
    end

    def load_ticket(operation_class, ticket_id)
      operation_class.dataset
        .with_fetch(id: ticket_id, subject: "打印机无法连接", status: "open")
        .where(id: ticket_id).first!
    end

    def find_receipt(idempotency_key)
      @receipts.values.find { |row| row[:idempotency_key] == idempotency_key }
    end

    def next_receipt_id
      @receipt_seq += 1
    end

    def insert_receipt(row)
      @receipts[row[:id]] = row.dup
      @domain.Receipt.insert(row)
    end

    def update_receipt(id, **fields)
      @receipts.fetch(id).merge!(fields)
      @domain.Receipt.where(id: id).update(fields)
    end

    def encode(value)
      JSON.generate(value)
    end
  end
end
