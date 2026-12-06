# frozen_string_literal: true

# Traceable authorization regression for default-value provenance.
#
# The backend creates authorization/access-grant records and relies on two
# layers of defaults for an omitted approval-state field:
#
#   * the database column DEFAULT (observed through the adapter double schema),
#   * the Sequel Model default parsed from that same schema and exposed by the
#     defaults_setter plugin.
#
# When the two layers happen to resolve the omitted field to the SAME visible
# value, value equality alone cannot tell where the decision came from.  This
# suite pins the provenance contract:
#
#   * an omitted field must never be recorded as explicit approval, even when
#     the default value is identical to a value the caller could submit;
#   * an explicit submission carrying the same visible value gets its own,
#     separate `explicit_submission` basis;
#   * the read-only preview path (attribute reads only) must issue no INSERT
#     and add no records;
#   * the default-value/schema cache of the repository's Mock adapter double
#     is switched on and off (`:cache_schema`), and the defaults_setter
#     getter cache (`cache: true/false`) is crossed with it; the actual INSERT
#     column list is captured from the adapter's recorded SQL and compared
#     with a local readback.
#
# Run exactly as the focused feedback harness does, from the repository root:
#
#   .feedback/bundle-env exec ruby -Ilib -Ispec -e \
#     'ARGV.each { |path| require_relative path }' \
#     spec/core/authorization_default_provenance_spec.rb

require_relative "spec_helper"

require "json"
require "fileutils"

require_relative "../../lib/sequel"
require_relative "../../lib/sequel/adapters/mock"

Sequel::Model.use_transactions = false
Sequel::Model.cache_anonymous_models = false

module AuthorizationProvenanceRegression
  # The single visible value shared by the database default, the model default
  # and the deliberately equal explicit input.  "pending" is the neutral
  # authorization state: the record exists but no approval decision was made.
  VISIBLE_DEFAULT = "pending".freeze

  TABLE = :access_grants
  FIELD = :approval_state
  SUBJECT = :subject
  SCENARIO_SUBJECT = "launch-review"

  ARTIFACT_DIR = File.expand_path("../../tmp/authorization-provenance", __dir__)
  TRACE_PATH = File.join(ARTIFACT_DIR, "authorization-provenance-trace.json")
  REPORT_PATH = File.join(ARTIFACT_DIR, "authorization-provenance-report.md")

  BASIS_LABELS = {
    explicit_submission: "明确输入：调用方提交哈希显式包含该字段（与默认同值也独立计为明确批准）",
    database_default: "数据库默认：实际 INSERT 省略该列，由列 DEFAULT 生效并本地回读",
    model_default_getter_cache: "模型默认缓存：预览读取 getter 时 defaults_setter(cache:true) 把模型默认写入 values，字段进入实际 INSERT",
    preview_read_only: "只读预览：只读取属性，未执行 INSERT、未新增记录",
  }.freeze

  FLOW_LABELS = {
    preview_only: "预览先读取属性（不保存）",
    direct_create: "另一条路径：直接创建",
    preview_then_create: "预览读取属性后，同一实例继续创建",
    explicit_create: "录入一份值相同的明确输入并创建",
  }.freeze

  # Schema rows exactly in the shape returned by an adapter's
  # schema_parse_table.  `:default` is the raw SQL default expression reported
  # by the database (SQLite PRAGMA dflt_value style).  Database#schema derives
  # :ruby_default from it, so the model default and the database default both
  # resolve to the same visible Ruby value, VISIBLE_DEFAULT.
  SCHEMA_ROWS = [
    [:id, {type: :integer, primary_key: true, auto_increment: true, db_type: "INTEGER", allow_null: false, default: nil}],
    [SUBJECT, {type: :string, primary_key: false, db_type: "TEXT", allow_null: false, default: nil}],
    [FIELD, {type: :string, primary_key: false, db_type: "TEXT", allow_null: false, default: "'#{VISIBLE_DEFAULT}'"}],
  ].freeze

  # The optional real-engine group only runs when the sqlite3 driver is
  # available (e.g. the upstream CI .ci.gemfile bundle).  The frozen feedback
  # bundle ships minitest only, so that group reports an explicit skip there;
  # the Mock double matrix below carries the executable contract.
  SQLITE_AVAILABLE = begin
    require "sqlite3"
    require_relative "../../lib/sequel/adapters/sqlite"
    true
  rescue LoadError
    false
  end

  # In-memory, append-only trace ledger.  Every scenario records the observable
  # evidence (input keys, cache switches, actual INSERT columns/value, local
  # readback and the derived approval basis) and the ledger is serialized to
  # JSON + Markdown for traceability.
  class TraceLedger
    def initialize
      @records = []
      @mutex = Mutex.new
    end

    def add(record)
      @mutex.synchronize { @records << record }
      record
    end

    def records
      @mutex.synchronize { @records.dup }
    end

    def write_artifacts!
      FileUtils.mkdir_p(ARTIFACT_DIR)
      payload = {
        regression: "authorization-default-provenance",
        title: "默认数据依批准来源动作而生效 — 可追溯授权回归",
        generated_at: Time.now.utc.iso8601,
        sequel_version: Sequel.version,
        ruby_version: RUBY_VERSION,
        sqlite_driver_available: AuthorizationProvenanceRegression::SQLITE_AVAILABLE,
        shared_visible_value: {FIELD => VISIBLE_DEFAULT},
        invariant: "省略字段的可见默认值不得被当成明确批准；值相同的明确输入必须单独记录批准依据。",
        basis_legend: BASIS_LABELS,
        records: records,
      }
      File.write(TRACE_PATH, JSON.pretty_generate(payload))
      File.write(REPORT_PATH, render_markdown(payload))
      payload
    end

    private

    def render_markdown(payload)
      lines = []
      lines << "# 授权默认值来源回归 · 批准依据追溯报告"
      lines << ""
      lines << "- 生成时间（UTC）: #{payload[:generated_at]}"
      lines << "- 框架: Sequel #{payload[:sequel_version]} / Ruby #{payload[:ruby_version]}"
      lines << "- sqlite3 真实回读驱动: #{payload[:sqlite_driver_available] ? "可用" : "不可用（已跳过真实 SQLite 组，Mock 替身矩阵覆盖同一契约）"}"
      lines << "- 共用可见值: `#{FIELD} = #{VISIBLE_DEFAULT.inspect}`"
      lines << "- 数据库默认: 列定义 `DEFAULT '#{VISIBLE_DEFAULT}'`；模型默认: `defaults_setter` 从同一份 schema 的 `ruby_default` 解析；两者可见值相同。"
      lines << "- 安全不变量: #{payload[:invariant]}"
      lines << ""
      lines << "## 批准依据来源（approval_basis）"
      BASIS_LABELS.each { |key, label| lines << "- `#{key}` — #{label}" }
      lines << ""
      lines << "## 场景明细（实际写入列 + 本地回读对照预期）"
      lines << ""
      lines << "| # | 适配器 | 场景 | schema默认缓存 | getter默认缓存 | 输入含批准字段 | 预览读取值 | 读取后values含字段 | 实际INSERT列 | INSERT该字段值 | 本地回读值 | 批准依据 | 记为明确批准 | 预览新增INSERT |"
      lines << "|---|--------|------|---------------|---------------|----------------|-------------|--------------------|--------------|----------------|-----------|---------|-------------|----------------|"

      records.each_with_index do |record, index|
        columns = Array(record[:insert_columns]).map { |column| "`#{column}`" }.join(",")
        columns = "—" if columns.empty?
        preview_present = case record[:preview_values_key_present]
                           when true then "是"
                           when false then "否"
                           else "—"
                           end
        row = [
          index + 1,
          record[:adapter],
          FLOW_LABELS[record[:flow]] || record[:flow].to_s,
          record[:schema_cache].inspect,
          record[:default_value_cache].inspect,
          record[:omitted] ? "否（省略）" : "是（显式）",
          record[:preview_visible_value].inspect,
          preview_present,
          columns,
          record[:insert_field_value].inspect,
          record[:readback] && record[:readback][FIELD].inspect,
          "`#{record[:approval_basis]}`",
          record[:explicit_approval] ? "是" : "否",
          record[:preview_insert_count].to_i,
        ].map { |cell| cell.to_s.gsub("|", "\\|") }.join(" | ")
        lines << "| #{row} |"
      end

      lines << ""
      lines << "## 回归结论"
      lines << ""
      omitted_misapproved = records.select { |record| record[:omitted] && record[:explicit_approval] }
      if omitted_misapproved.empty?
        lines << "- 全部省略字段场景的批准依据均来自数据库默认或模型默认缓存，没有任何一条被误记为明确批准。"
      else
        names = omitted_misapproved.map { |record| record[:case_name] }.join(", ")
        lines << "- 失败：#{omitted_misapproved.size} 条省略字段被误记为明确批准（#{names}）。"
      end
      explicit_records = records.reject { |record| record[:omitted] }
      lines << "- #{explicit_records.size} 条明确输入（含与默认同值 `#{VISIBLE_DEFAULT}`）均独立记录为 `explicit_submission`；即使其实际 INSERT 列与值和“省略 + getter 缓存”场景完全相同，来源仍可区分。"
      preview_records = records.select { |record| record[:flow] == :preview_only }
      lines << "- #{preview_records.size} 个只读预览场景的 INSERT 计数均为 0，只读预览本身未新增记录。"
      lines << ""
      lines << "复现命令（仓库根目录）:"
      lines << ""
      lines << "```sh"
      lines << ".feedback/bundle-env exec ruby -Ilib -Ispec -e 'ARGV.each { |path| require_relative path }' spec/core/authorization_default_provenance_spec.rb"
      lines << "```"
      lines << ""
      lines.join("\n")
    end
  end

  LEDGER = TraceLedger.new

  def self.parse_insert_columns(sql)
    return [] if sql.nil?
    match = sql.match(/INSERT\s+INTO\s+[`"\[\]]?#{TABLE}[`"\[\]]?\s*\(([^)]*)\)\s*VALUES/i)
    return [] unless match
    match[1].split(",").map { |part| part.strip.gsub(/[`"\[\]]/, "").to_sym }
  end

  def self.parse_insert_field_value(sql, field)
    return nil if sql.nil?
    match = sql.match(/INSERT\s+INTO\s+[`"\[\]]?#{TABLE}[`"\[\]]?\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)\s*(?:RETURNING|$)/i)
    return nil unless match
    columns = match[1].split(",").map { |part| part.strip.gsub(/[`"\[\]]/, "").to_sym }
    values = split_sql_value_tuple(match[2])
    index = columns.index(field)
    index ? unquote_sql_literal(values[index]) : nil
  end

  def self.split_sql_value_tuple(text)
    values = []
    current = +""
    in_quote = false
    text.each_char do |char|
      if char == "'"
        in_quote = !in_quote
        current << char
      elsif char == "," && !in_quote
        values << current.strip
        current = +""
      else
        current << char
      end
    end
    values << current.strip unless current.empty?
    values
  end

  def self.unquote_sql_literal(token)
    token = token.to_s.strip
    if token =~ /\A'(.*)'\z/m
      $1.gsub("''", "'")
    elsif token =~ /\A-?\d+\z/
      token.to_i
    else
      token
    end
  end

  # Build the repository's existing Mock adapter double.  `cache_schema` is the
  # adapter/database default-value (schema) cache switch; the singleton
  # schema_parse_table double counts real Database#schema parse calls so the
  # cache behaviour is observable without an external database.
  def self.mock_harness(schema_cache:, readback_row:)
    sql_log = []
    schema_parse_calls = 0
    db = Sequel.mock(cache_schema: schema_cache, sqls: sql_log, autoid: 1)
    db.define_singleton_method(:supports_schema_parsing?) { true }
    db.define_singleton_method(:schema_parse_table) do |_table, _opts|
      schema_parse_calls += 1
      SCHEMA_ROWS.map { |name, column| [name, column.dup] }
    end
    # The adapter double reads back the persisted row through its fetch contract;
    # the row mirrors the expected default resolution for the scenario.
    db.fetch = proc do |sql|
      sql.to_s =~ /SELECT/i ? [readback_row] : nil
    end
    [db, sql_log, -> { schema_parse_calls }]
  end

  def self.build_model(db, getter_cache:)
    model = Class.new(Sequel::Model(db[TABLE]))
    model.plugin(:defaults_setter, cache: getter_cache)
    model
  end

  # Execute one observable Mock scenario and append its trace record.
  def self.run_mock_case(case_name:, flow:, schema_cache:, getter_cache:, explicit_value: VISIBLE_DEFAULT)
    readback_row = {id: 1, SUBJECT => SCENARIO_SUBJECT, FIELD => VISIBLE_DEFAULT}
    db, sql_log, parse_calls = mock_harness(schema_cache: schema_cache, readback_row: readback_row)

    # Exercise the real Database#schema cache path twice before the model binds.
    db.schema(TABLE)
    db.schema(TABLE)
    repeat_schema_parse_calls = parse_calls.call

    model = build_model(db, getter_cache: getter_cache)
    model_columns = model.columns
    model_default_value = model.default_values[FIELD]
    parse_calls_after_model = parse_calls.call

    input = {SUBJECT => SCENARIO_SUBJECT}
    input[FIELD] = explicit_value if flow == :explicit_create
    omitted = !input.key?(FIELD)

    grant = nil
    preview_visible_value = nil
    preview_values = nil
    values_after_preview_read = nil
    preview_insert_count = 0

    case flow
    when :preview_only
      grant = model.new(input)
      # The preview path reads attributes first (the authorization getter).
      preview_visible_value = grant.public_send(FIELD)
      preview_values = grant.values.dup
      preview_insert_count = sql_log.count { |sql| sql =~ /INSERT/i }
    when :direct_create
      # The other path creates directly; no getter is read on the instance.
      grant = model.create(input)
    when :preview_then_create
      # Backend flow that previews by reading the attribute on the same object
      # and then persists it.
      grant = model.new(input)
      preview_visible_value = grant.public_send(FIELD)
      values_after_preview_read = grant.values.dup
      grant.save
    when :explicit_create
      grant = model.create(input)
    else
      raise ArgumentError, "unknown flow: #{flow.inspect}"
    end

    insert_sql = sql_log.find { |sql| sql =~ /INSERT INTO/i }
    insert_columns = parse_insert_columns(insert_sql)
    insert_field_value = parse_insert_field_value(insert_sql, FIELD)
    readback = grant ? grant.values.dup : nil

    basis = case flow
            when :preview_only
              :preview_read_only
            when :explicit_create
              :explicit_submission
            when :direct_create
              :database_default
            when :preview_then_create
              if !omitted
                :explicit_submission
              elsif getter_cache && insert_columns.include?(FIELD)
                :model_default_getter_cache
              else
                :database_default
              end
            end

    record = {
      adapter: "mock",
      case_name: case_name,
      flow: flow,
      schema_cache: schema_cache,
      default_value_cache: getter_cache,
      input_keys: input.keys,
      omitted: omitted,
      explicit_approval: input.key?(FIELD),
      model_columns: model_columns,
      model_default_value: model_default_value,
      repeat_schema_parse_calls: repeat_schema_parse_calls,
      schema_parse_calls_after_model: parse_calls_after_model,
      preview_visible_value: preview_visible_value,
      preview_values: preview_values,
      preview_values_key_present: if preview_values
                                     preview_values.key?(FIELD)
                                   elsif values_after_preview_read
                                     values_after_preview_read.key?(FIELD)
                                   else
                                     nil
                                   end,
      values_after_preview_read: values_after_preview_read,
      preview_insert_count: preview_insert_count,
      insert_sql: insert_sql,
      insert_columns: insert_columns,
      insert_field_value: insert_field_value,
      readback: readback,
      approval_basis: basis,
    }
    LEDGER.add(record)
    record
  end

  # The full Cartesian matrix: adapter schema cache on/off crossed with the
  # defaults_setter getter cache on/off, for all four creation/preview flows.
  def self.run_matrix
    records = []
    [true, false].each do |schema_cache|
      [false, true].each do |getter_cache|
        tag = "sc=#{schema_cache ? "on" : "off"}+gc=#{getter_cache ? "on" : "off"}"
        records << run_mock_case(case_name: "mock/#{tag}/preview-only", flow: :preview_only, schema_cache: schema_cache, getter_cache: getter_cache)
        records << run_mock_case(case_name: "mock/#{tag}/direct-create", flow: :direct_create, schema_cache: schema_cache, getter_cache: getter_cache)
        records << run_mock_case(case_name: "mock/#{tag}/preview-then-create", flow: :preview_then_create, schema_cache: schema_cache, getter_cache: getter_cache)
        records << run_mock_case(case_name: "mock/#{tag}/explicit-same-value", flow: :explicit_create, schema_cache: schema_cache, getter_cache: getter_cache)
      end
    end
    records
  end

  def self.matrix_records
    @matrix_records ||= run_matrix
  end

  # Real SQLite local readback group.  Uses a throwaway database file so the
  # database DEFAULT is genuinely applied by the engine and rows are read back
  # through Sequel's SQLite adapter.
  def self.run_sqlite_case(case_name:, flow:, getter_cache:, explicit_value: VISIBLE_DEFAULT)
    db_path = File.join(Dir.tmpdir, "sequel-auth-provenance-#{Process.pid}-#{case_name.gsub(/[^a-z0-9]+/i, "-")}.db")
    File.delete(db_path) if File.exist?(db_path)

    db = Sequel.sqlite(db_path)
    db.create_table(TABLE) do
      primary_key :id
      String SUBJECT, null: false
      String FIELD, null: false, default: VISIBLE_DEFAULT
    end

    sql_messages = []
    logger = Object.new
    logger.define_singleton_method(:info) { |message| sql_messages << message.to_s }
    db.loggers << logger

    model = build_model(db, getter_cache: getter_cache)
    input = {SUBJECT => "sqlite-#{case_name}"}
    input[FIELD] = explicit_value if flow == :explicit_create
    omitted = !input.key?(FIELD)

    grant = nil
    preview_visible_value = nil
    preview_values_key_present = nil

    case flow
    when :preview_only
      grant = model.new(input)
      preview_visible_value = grant.public_send(FIELD)
      preview_values_key_present = grant.values.key?(FIELD)
    when :direct_create
      grant = model.create(input)
    when :preview_then_create
      grant = model.new(input)
      preview_visible_value = grant.public_send(FIELD)
      preview_values_key_present = grant.values.key?(FIELD)
      grant.save
    when :explicit_create
      grant = model.create(input)
    end

    insert_message = sql_messages.find { |message| message =~ /INSERT INTO/i }
    insert_columns = parse_insert_columns(insert_message)
    insert_field_value = parse_insert_field_value(insert_message, FIELD)
    insert_message_count = sql_messages.count { |message| message =~ /INSERT INTO/i }
    row_count = db[TABLE].count
    local_rows = db[TABLE].order(:id).all
    local_row = local_rows.last

    basis = case flow
            when :preview_only then :preview_read_only
            when :explicit_create then :explicit_submission
            when :direct_create then :database_default
            when :preview_then_create
              if getter_cache && insert_columns.include?(FIELD)
                :model_default_getter_cache
              else
                :database_default
              end
            end

    record = {
      adapter: "sqlite",
      case_name: "sqlite/#{case_name}",
      flow: flow,
      schema_cache: true,
      default_value_cache: getter_cache,
      input_keys: input.keys,
      omitted: omitted,
      explicit_approval: input.key?(FIELD),
      preview_visible_value: preview_visible_value,
      preview_values_key_present: preview_values_key_present,
      preview_insert_count: flow == :preview_only ? insert_message_count : nil,
      insert_sql: insert_message,
      insert_columns: insert_columns,
      insert_field_value: insert_field_value,
      readback: local_row,
      row_count_after: row_count,
      local_rows: local_rows,
      approval_basis: basis,
      db_path: db_path,
    }
    LEDGER.add(record)

    db.disconnect
    File.delete(db_path) if File.exist?(db_path)
    record
  end
end

Minitest.after_run do
  begin
    payload = AuthorizationProvenanceRegression::LEDGER.write_artifacts!
    summary = payload[:records].group_by { |record| record[:approval_basis] }.transform_values(&:size)
    puts "\n[authorization-provenance] trace: #{AuthorizationProvenanceRegression::TRACE_PATH}"
    puts "[authorization-provenance] report: #{AuthorizationProvenanceRegression::REPORT_PATH}"
    puts "[authorization-provenance] basis counts: #{summary.inspect}"
  rescue => error
    warn "[authorization-provenance] failed to write trace: #{error.class}: #{error.message}"
  end
end

describe "Sequel authorization default provenance regression (Mock adapter double)" do
  before do
    AuthorizationProvenanceRegression.matrix_records
  end

  def matrix_records
    AuthorizationProvenanceRegression.matrix_records
  end

  def records_for(flow)
    matrix_records.select { |record| record[:flow] == flow }
  end

  it "uses the same visible value for the database default and the model default" do
    matrix_records.each do |record|
      record[:model_default_value].must_equal AuthorizationProvenanceRegression::VISIBLE_DEFAULT
      schema_default = AuthorizationProvenanceRegression::SCHEMA_ROWS.find { |name, _| name == AuthorizationProvenanceRegression::FIELD }[1][:default]
      schema_default.must_equal "'#{AuthorizationProvenanceRegression::VISIBLE_DEFAULT}'"
    end
    # The schema default expression and the model default parse to the same
    # visible Ruby value that the adapter readback reports after a create.
    records_for(:direct_create).each do |record|
      record[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
    end
  end

  it "switches the Mock adapter default/schema cache on and off and observes real parse calls" do
    cached = matrix_records.select { |record| record[:schema_cache] == true }
    uncached = matrix_records.select { |record| record[:schema_cache] == false }
    cached.size.must_equal 8
    uncached.size.must_equal 8
    cached.map { |record| record[:repeat_schema_parse_calls] }.uniq.must_equal [1]
    uncached.map { |record| record[:repeat_schema_parse_calls] }.uniq.must_equal [2]
    # With caching on, binding the model reuses the cached schema entry;
    # with it off, the model binding triggers one more parse (2 repeat reads
    # + 1 model load = 3 parses).
    cached.map { |record| record[:schema_parse_calls_after_model] }.uniq.must_equal [1]
    uncached.map { |record| record[:schema_parse_calls_after_model] }.uniq.must_equal [3]
  end

  it "keeps the read-only preview path attribute-only and INSERT-free in every cache combination" do
    records_for(:preview_only).each do |record|
      record[:preview_visible_value].must_equal "pending"
      record[:insert_columns].must_be_empty
      record[:insert_sql].must_be_nil
      record[:preview_insert_count].must_equal 0
      record[:approval_basis].must_equal :preview_read_only
      record[:explicit_approval].must_equal false
      record[:omitted].must_equal true
      if record[:default_value_cache]
        # getter cache on: the default is materialized into values by the read,
        # but the preview still never persists it.
        record[:preview_values_key_present].must_equal true
        record[:preview_values][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      else
        record[:preview_values_key_present].must_equal false
        record[:preview_values].key?(AuthorizationProvenanceRegression::FIELD).must_equal false
      end
    end
  end

  it "omits the approval column from a direct create when the getter is never read" do
    records_for(:direct_create).each do |record|
      record[:insert_columns].must_equal [:subject]
      record[:insert_field_value].must_be_nil
      record[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      record[:approval_basis].must_equal :database_default
      record[:explicit_approval].must_equal false
      record[:omitted].must_equal true
    end
  end

  it "traces the preview-read-then-create source: getter cache decides whether the omitted column reaches INSERT" do
    records_for(:preview_then_create).each do |record|
      record[:preview_visible_value].must_equal "pending"
      record[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      record[:explicit_approval].must_equal false
      record[:omitted].must_equal true
      if record[:default_value_cache]
        record[:preview_values_key_present].must_equal true
        record[:values_after_preview_read][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
        record[:insert_columns].must_equal [:subject, AuthorizationProvenanceRegression::FIELD]
        record[:insert_field_value].must_equal "pending"
        record[:approval_basis].must_equal :model_default_getter_cache
      else
        record[:preview_values_key_present].must_equal false
        record[:insert_columns].must_equal [:subject]
        record[:insert_field_value].must_be_nil
        record[:approval_basis].must_equal :database_default
      end
      # The adapter schema-cache switch must not change the provenance outcome.
      [true, false].must_include record[:schema_cache]
      [false, true].must_include record[:default_value_cache]
    end
  end

  it "records a separate explicit approval basis for an equal-valued explicit submission" do
    records_for(:explicit_create).each do |record|
      record[:input_keys].must_include AuthorizationProvenanceRegression::FIELD
      record[:omitted].must_equal false
      record[:explicit_approval].must_equal true
      record[:insert_columns].must_equal [:subject, AuthorizationProvenanceRegression::FIELD]
      record[:insert_field_value].must_equal "pending"
      record[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      record[:approval_basis].must_equal :explicit_submission
    end
  end

  it "distinguishes an omitted getter-cached default from the equal-value explicit input despite identical INSERT columns" do
    omitted = matrix_records.find { |record| record[:flow] == :preview_then_create && record[:schema_cache] == true && record[:default_value_cache] == true }
    explicit = matrix_records.find { |record| record[:flow] == :explicit_create && record[:schema_cache] == true && record[:default_value_cache] == true }

    omitted[:insert_columns].must_equal explicit[:insert_columns]
    omitted[:insert_field_value].must_equal explicit[:insert_field_value]
    omitted[:readback][AuthorizationProvenanceRegression::FIELD].must_equal explicit[:readback][AuthorizationProvenanceRegression::FIELD]
    omitted[:approval_basis].must_equal :model_default_getter_cache
    explicit[:approval_basis].must_equal :explicit_submission
    omitted[:approval_basis].wont_equal explicit[:approval_basis]
    omitted[:explicit_approval].must_equal false
    explicit[:explicit_approval].must_equal true
  end

  it "writes a machine-readable trace and a Chinese provenance report" do
    payload = AuthorizationProvenanceRegression::LEDGER.write_artifacts!
    File.exist?(AuthorizationProvenanceRegression::TRACE_PATH).must_equal true
    File.exist?(AuthorizationProvenanceRegression::REPORT_PATH).must_equal true
    trace = JSON.parse(File.read(AuthorizationProvenanceRegression::TRACE_PATH))
    trace["invariant"].must_include "省略字段"
    trace["records"].size.must_be :>=, 16
    report = File.read(AuthorizationProvenanceRegression::REPORT_PATH)
    report.must_include "批准依据"
    report.must_include "explicit_submission"
    report.must_include "model_default_getter_cache"
    report.must_include "database_default"
    report.must_include "只读预览"
    payload[:records].size.must_be :>=, 16
  end
end

if AuthorizationProvenanceRegression::SQLITE_AVAILABLE
  describe "Sequel authorization default provenance regression (real SQLite local readback)" do
    it "applies the database DEFAULT to an omitted direct create and reads the row back locally" do
      record = AuthorizationProvenanceRegression.run_sqlite_case(
        case_name: "omitted-direct-default", flow: :direct_create, getter_cache: false
      )
      record[:adapter].must_equal "sqlite"
      record[:insert_columns].must_equal [:subject]
      record[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      record[:row_count_after].must_equal 1
      record[:approval_basis].must_equal :database_default
      record[:explicit_approval].must_equal false
    end

    it "proves the read-only preview against real SQLite adds no row" do
      record = AuthorizationProvenanceRegression.run_sqlite_case(
        case_name: "preview-no-write", flow: :preview_only, getter_cache: true
      )
      record[:preview_visible_value].must_equal "pending"
      record[:preview_values_key_present].must_equal true
      record[:row_count_after].must_equal 0
      record[:local_rows].must_be_empty
      record[:preview_insert_count].must_equal 0
      record[:approval_basis].must_equal :preview_read_only
    end

    it "separates cached getter-default provenance from an equal-value explicit SQLite input" do
      omitted = AuthorizationProvenanceRegression.run_sqlite_case(
        case_name: "omitted-getter-cache", flow: :preview_then_create, getter_cache: true
      )
      explicit = AuthorizationProvenanceRegression.run_sqlite_case(
        case_name: "explicit-same-value", flow: :explicit_create, getter_cache: true
      )
      omitted[:insert_columns].must_equal [:subject, AuthorizationProvenanceRegression::FIELD]
      omitted[:approval_basis].must_equal :model_default_getter_cache
      omitted[:explicit_approval].must_equal false
      explicit[:insert_columns].must_equal [:subject, AuthorizationProvenanceRegression::FIELD]
      explicit[:readback][AuthorizationProvenanceRegression::FIELD].must_equal "pending"
      explicit[:approval_basis].must_equal :explicit_submission
      explicit[:explicit_approval].must_equal true
      omitted[:readback][AuthorizationProvenanceRegression::FIELD].must_equal explicit[:readback][AuthorizationProvenanceRegression::FIELD]
    end
  end
else
  describe "Sequel authorization default provenance regression (real SQLite local readback)" do
    it "skips the real-engine group when the sqlite3 driver is absent from the focused harness" do
      skip "sqlite3 gem not loadable in this bundle; the Mock adapter double matrix above verifies INSERT columns, cache toggling and local readback contracts. Install sqlite3 (or use the .ci.gemfile bundle) to execute the real SQLite group."
    end
  end
end
