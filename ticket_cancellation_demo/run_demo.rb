# frozen_string_literal: true

require "time"
require "json"
require "fileutils"
require_relative "../lib/sequel"
require_relative "models"
require_relative "cancellation_service"

module TicketCancellation
  class Demo
    ARTIFACT_DIR = File.expand_path("artifacts", __dir__)
    SQL_DIR = File.join(ARTIFACT_DIR, "sql")

    TICKET_ROW = { id: 1001, subject: "打印机无法连接", status: "open" }.freeze
    INTAKE_ROW = { id: 4001, ticket_id: 1001, message_id: "<msg-1001@mailer>" }.freeze

    def self.run
      FileUtils.mkdir_p(SQL_DIR)
      new.execute
    end

    def execute
      # mock 的 SELECT 回放假数据；DELETE/UPDATE 均返回 1 行受影响；
      # :sqls 传入外部数组，即使调用 #sqls 也保留全量记录
      @main_sql_store = []
      @audit_sql_store = []
      main_db = Sequel.mock(numrows: 1, fetch: proc { |sql| fetch_row(sql) }, sqls: @main_sql_store)
      audit_db = Sequel.mock(numrows: 1, fetch: nil, sqls: @audit_sql_store)
      domain = Domain.build(main_db)
      service = CancellationService.new(domain, main_db, audit_db)

      approved = %i[purge_exclusive_attachments unlink_shared_tags purge_exclusive_intake]
      @report = { scenarios: [] }

      # 场景一：后段回调失败 -> 整笔回滚（附件清理已尝试，标签解除未执行，票据仍在）
      domain.IntakeEmail.fail_next_after_destroy!
      receipt1, outcome1 = service.call(
        ticket_id: 1001,
        idempotency_key: "cancel-1001-0001",
        approved: approved,
        note: "first attempt: post-hook failure expected"
      )
      record_scenario("failed_then_rolled_back", receipt1, outcome1)

      # 场景二：关闭失败注入后用新幂等键重试 -> 成功提交
      domain.IntakeEmail.disable_failure!
      receipt2, outcome2 = service.call(
        ticket_id: 1001,
        idempotency_key: "cancel-1001-0002",
        approved: approved,
        note: "retry: post-hook fixed, expect commit"
      )
      record_scenario("retry_succeeded", receipt2, outcome2)

      # 场景三：重复提交已生效的幂等键 -> 直接抑制，零业务 SQL
      dup_sql_start = service.main_sql.size
      receipt3, outcome3 = service.call(
        ticket_id: 1001,
        idempotency_key: "cancel-1001-0002",
        approved: approved,
        note: "duplicate submission of effective key"
      )
      record_duplicate(receipt3, service.main_sql[dup_sql_start..])

      # 场景四：当次只批准“解除共用标签关系”，附件/来件依赖不得挂载
      partial = %i[unlink_shared_tags]
      receipt4, outcome4 = service.call(
        ticket_id: 1001,
        idempotency_key: "cancel-1001-partial",
        approved: partial,
        note: "partial approval: only shared-tag unlink permitted"
      )
      record_scenario("partial_approval_only_unlink", receipt4, outcome4)

      write_replay_artifacts(service)
      write_report
      print_console_summary
    end

    private

    # 按 SQL 内容返回固定样本行，保证 destroy 依赖链加载到正确对象
    def fetch_row(sql)
      if sql.include?("FROM tickets")
        TICKET_ROW
      elsif sql.include?("FROM intake_emails")
        INTAKE_ROW
      end
    end

    def record_scenario(name, receipt, outcome)
      @report[:scenarios] << {
        name: name,
        outcome: outcome.to_s,
        receipt_state: receipt[:state],
        idempotency_key: receipt[:idempotency_key],
        approved_actions: JSON.parse(receipt[:approved_actions]),
        hook_order: JSON.parse(receipt[:hook_order]),
        business_sql: JSON.parse(receipt[:sql_stream])
      }
    end

    def record_duplicate(receipt, business_sql)
      @report[:scenarios] << {
        name: "duplicate_suppressed",
        outcome: "duplicate",
        receipt_state: receipt[:state],
        idempotency_key: receipt[:idempotency_key],
        approved_actions: JSON.parse(receipt[:approved_actions]),
        hook_order: TicketCancellation.recorder.to_a,
        business_sql: business_sql
      }
    end

    # 每个场景的业务 SQL 流单独落盘，供本机 SQLite 客户端回放。
    # mock 记录的是无分号的裸 SQL，sqlite3 CLI 依赖分号界定语句，落盘时逐条补齐
    def write_replay_artifacts(service)
      @report[:scenarios].each do |scenario|
        path = File.join(SQL_DIR, "#{scenario[:name]}.sql")
        body = scenario[:business_sql].map { |sql| "#{sql};" }.join("\n")
        File.write(path, body.empty? ? "" : "#{body}\n")
      end
      File.write(File.join(SQL_DIR, "audit_receipts.sql"),
                 service.audit_sql.map { |sql| "#{sql};" }.join("\n") + "\n")
    end

    def write_report
      File.write(File.join(ARTIFACT_DIR, "demo_report.json"), JSON.pretty_generate(@report))
    end

    def print_console_summary
      @report[:scenarios].each do |scenario|
        puts "== #{scenario[:name]} => #{scenario[:outcome]} / receipt=#{scenario[:receipt_state]}"
        scenario[:hook_order].each { |event| puts "   hook: #{event}" }
        if scenario[:business_sql].empty?
          puts "   sql : (none — no business SQL emitted)"
        else
          scenario[:business_sql].each { |sql| puts "   sql : #{sql}" }
        end
        puts
      end
    end
  end
end

TicketCancellation::Demo.run if $PROGRAM_NAME == __FILE__
