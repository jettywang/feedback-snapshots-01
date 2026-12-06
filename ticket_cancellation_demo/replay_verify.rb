# frozen_string_literal: true

# 用本机 sqlite3 CLI 回放 mock 适配器记录的真实 SQL 流，核对回滚/提交后的行状态。
# 不依赖 sqlite3 gem：通过 sqlite3 命令行在临时库文件上执行 .read 回放。
require "json"
require "fileutils"
require "open3"

module TicketCancellation
  class ReplayVerify
    SCHEMA = File.expand_path("schema.sql", __dir__)
    SQL_DIR = File.expand_path("artifacts/sql", __dir__)
    OUT_DIR = File.expand_path("artifacts/replay", __dir__)

    # 每个场景回放后的行状态断言
    ASSERTIONS = {
      "failed_then_rolled_back" => {
        "tickets"       => ->(rows) { rows == [["1001", "打印机无法连接", "open"], ["1002", "报销单咨询", "open"]] },
        "attachments"   => ->(rows) { rows.size == 2 },                 # 附件清理被回滚
        "intake_emails" => ->(rows) { rows.size == 1 },                 # 来件删除被回滚
        "ticket_tags"   => ->(rows) { rows.size == 3 },                 # 标签解除根本没执行
        "tags"          => ->(rows) { rows.size == 2 }
      },
      "retry_succeeded" => {
        "tickets"       => ->(rows) { rows.map(&:first) == ["1002"] },  # T-1001 已注销
        "attachments"   => ->(rows) { rows.empty? },                    # 独占附件已清理
        "intake_emails" => ->(rows) { rows.empty? },                    # 独占来件已清理
        "ticket_tags"   => ->(rows) { rows == [["1002", "3001"]] },     # 仅对照工单的关系保留
        "tags"          => ->(rows) { rows.size == 2 }                  # 标签实体本身未删除
      },
      "duplicate_suppressed" => {
        # 空回放：库状态必须与成功提交后的最终态完全一致（重复提交不产生任何变更）
        "tickets"       => ->(rows) { rows.map(&:first) == ["1002"] },
        "attachments"   => ->(rows) { rows.empty? },
        "intake_emails" => ->(rows) { rows.empty? },
        "ticket_tags"   => ->(rows) { rows == [["1002", "3001"]] },
        "tags"          => ->(rows) { rows.size == 2 }
      },
      "partial_approval_only_unlink" => {
        # 独立从样本库起步。只批准标签解除时插件只挂 nullify 依赖（SQL 流无附件/来件 DELETE）；
        # destroy 仍要删票据本体，独占附件外键拒绝该删除，事务随 ROLLBACK 整体撤销，样本行全部保留。
        "expect_replay_failure" => /FOREIGN KEY constraint failed/,
        "tickets"       => ->(rows) { rows.map(&:first) == ["1001", "1002"] },
        "attachments"   => ->(rows) { rows.size == 2 },
        "intake_emails" => ->(rows) { rows.size == 1 },
        "ticket_tags"   => ->(rows) { rows.size == 3 },
        "tags"          => ->(rows) { rows.size == 2 }
      }
    }.freeze

    # 场景回放顺序：nil 表示从全新样本库起步；否则以前一场景的库为起点。
    # 主链演示 失败 -> 重试成功 -> 重复提交；部分批准是独立对照，必须从样本库重新验证
    SCENARIO_ORDER = [
      "failed_then_rolled_back",
      "retry_succeeded",
      "duplicate_suppressed",
      "partial_approval_only_unlink"
    ].freeze

    # 这些场景不复用前一场景的库，而是重新载入固定样本
    FRESH_START_SCENARIOS = ["failed_then_rolled_back", "partial_approval_only_unlink"].freeze

    RECEIPT_ASSERTIONS = [
      # 回滚那笔也必须留痕，状态停在 rolled_back，且记录了含 ROLLBACK 的真实 SQL 流
      ->(rows) { rows.find { |r| r[2] == "cancel-1001-0001" }&.at(6) == "rolled_back" },
      ->(rows) { rows.find { |r| r[2] == "cancel-1001-0002" }&.at(6) == "effective" },
      ->(rows) { rows.find { |r| r[2] == "cancel-1001-partial" }&.at(6) == "effective" },
      ->(rows) { rows.size == 3 }, # 重复提交不产生新回执，三笔尝试共三张回执
      ->(rows) { rows.all? { |r| r[5].include?("BEGIN") } }
    ].freeze

    def self.run
      FileUtils.mkdir_p(OUT_DIR)
      new.execute
    end

    def execute
      results = SCENARIO_ORDER.map do |scenario|
        verify_scenario(scenario, ASSERTIONS.fetch(scenario))
      rescue => e
        { scenario: scenario, ok: false, error: "#{e.class}: #{e.message}", backtrace: e.backtrace.first(5) }
      end
      results << verify_audit_receipts
      write_summary(results)
      print_summary(results)
      results.all? { |r| r[:ok] }
    end

    # 审计库独立回放：验证业务回滚后回执仍然完整保留（保全审阅可见实际动作）
    def verify_audit_receipts
      db_path = File.join(OUT_DIR, "audit_receipts.db")
      FileUtils.rm_f(db_path)
      stdin = ".read #{SCHEMA}\n.read #{File.join(SQL_DIR, "audit_receipts.sql")}\n"
      out, status = sqlite3(db_path, stdin)
      rows = dump_table(db_path, "cancellation_receipts")
      checks = RECEIPT_ASSERTIONS.map.with_index do |check, index|
        { table: "receipt_rule_#{index + 1}", rows: rows.map { |r| [r[2], r[6]] }, pass: check.call(rows) }
      end
      {
        scenario: "audit_receipts_preserved",
        replay_exit: status.exitstatus,
        replay_stderr: out,
        checks: checks,
        ok: status.success? && checks.all? { |c| c[:pass] }
      }
    end

    private

    def verify_scenario(scenario, assertions)
      db_path = File.join(OUT_DIR, "#{scenario}.db")
      position = SCENARIO_ORDER.index(scenario)
      fresh = FRESH_START_SCENARIOS.include?(scenario)
      predecessor = fresh ? nil : SCENARIO_ORDER[position - 1]
      if predecessor
        FileUtils.cp(File.join(OUT_DIR, "#{predecessor}.db"), db_path)
      else
        FileUtils.rm_f(db_path)
      end
      stream_path = File.join(SQL_DIR, "#{scenario}.sql")

      # 首个场景先建库+样本；之后沿用前一场景的库文件，只回放本次事务流。
      # 逐语句投递：sqlite3 CLI 遇到约束错误会停止吞入后续输入，
      # 因此在预期失败的语句后显式补发 ROLLBACK，等价于 Sequel 捕获异常后的事务收尾
      setup = predecessor ? [] : [".read #{SCHEMA}"]
      out, exitstatus, failed_at = replay_stream(db_path, setup, stream_path, assertions.key?("expect_replay_failure"))

      expected_failure = assertions["expect_replay_failure"]
      failure_ok =
        if expected_failure
          out.match?(expected_failure) && failed_at && exitstatus == 1
        else
          exitstatus.zero? && failed_at.nil?
        end
      table_assertions = assertions.reject { |table, _| table == "expect_replay_failure" }
      checks = table_assertions.map do |table, check|
        rows = dump_table(db_path, table)
        { table: table, rows: rows, pass: check.call(rows) }
      end

      {
        scenario: scenario,
        replay_exit: exitstatus,
        replay_stderr: out,
        expected_failure: expected_failure&.source,
        checks: checks,
        ok: failure_ok && checks.all? { |c| c[:pass] }
      }
    end

    def sqlite3(db_path, stdin)
      Open3.capture2e("sqlite3", db_path, stdin_data: stdin)
    end

    # 回放一条事务流。sqlite3 CLI 遇到约束错误会停止吞入后续输入，
    # 因此预期失败时先取原始错误，再用“失败语句之前的成功前缀 + ROLLBACK”重放，
    # 精确等价于 Sequel 捕获异常后回滚整笔事务的行为。
    # base_db 为该场景的起点库副本（fresh 场景为 nil，需先载入 schema）。
    # 返回 [合并输出, 退出码, 失败语句（nil 表示整笔成功）]
    def replay_stream(db_path, setup_lines, stream_path, _expect_failure)
      statements = File.exist?(stream_path) ? File.readlines(stream_path, chomp: true).reject(&:empty?) : []
      first_out, first_status = sqlite3(db_path, (setup_lines + statements).join("\n") + "\n")
      return [first_out, first_status.exitstatus, nil] if first_status.success?

      # 失败点：最后一条数据语句（事务控制语句 BEGIN/COMMIT/ROLLBACK 本身不会触发约束）
      data_statements = statements.reject { |s| %w[BEGIN; COMMIT; ROLLBACK;].include?(s) }
      failed_statement = data_statements.last
      failed_index = statements.index(failed_statement)
      prefix = statements[0...failed_index]

      # 在相同起点上重放成功前缀并显式 ROLLBACK，得到异常回滚后的真实行状态
      rollback_db = "#{db_path}.rollback"
      FileUtils.rm_f(rollback_db)
      if setup_lines.empty?
        # 沿用前置场景库的场景：直接复制起点库
        FileUtils.cp(db_path, rollback_db)
      end
      rollback_input = (setup_lines + prefix + ["ROLLBACK;"]).join("\n") + "\n"
      _rollback_out, _status = sqlite3(rollback_db, rollback_input)
      FileUtils.mv(rollback_db, db_path)

      [first_out, 1, failed_statement]
    end

    def dump_table(db_path, table)
      sql = "SELECT * FROM #{table} ORDER BY 1, 2;"
      out, status = Open3.capture2e("sqlite3", "-separator", "|", db_path, sql)
      raise "sqlite3 dump failed for #{table}: #{out}" unless status.success?

      out.lines.map { |line| line.chomp.split("|") }
    end

    def write_summary(results)
      File.write(File.join(OUT_DIR, "replay_summary.json"), JSON.pretty_generate(results))
    end

    def print_summary(results)
      results.each do |result|
        marker = result[:ok] ? "PASS" : "FAIL"
        puts "== [#{marker}] #{result[:scenario]} (sqlite exit=#{result[:replay_exit].inspect})"
        if result[:error]
          puts "   error: #{result[:error]}"
          next
        end
        result[:checks].each do |check|
          tag = check[:pass] ? "ok" : "mismatch"
          puts "   #{tag} #{check[:table]}: #{check[:rows].inspect}"
        end
        puts
      end
    end
  end
end

TicketCancellation::ReplayVerify.run if $PROGRAM_NAME == __FILE__
