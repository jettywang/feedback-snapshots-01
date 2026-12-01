#!/usr/bin/env ruby
# frozen_string_literal: true

# =============================================================================
# PaperTrail 审批状态变更 —— 本地可重跑归因核对
#
# 复跑:
#   bash audit/run.sh
#   或: /opt/homebrew/opt/ruby/bin/ruby audit/run_attribution_audit.rb
#
# 设计原则:
#   * 直接加载仓库 lib/ 下的真实 PaperTrail 源码与 .feedback/vendor 中的
#     ActiveRecord 8.1，驱动真实的 after_update 回调 -> Request 作用域 ->
#     Events::Update#data -> Version#save! -> SQLite 持久化路径。
#   * 不修改 lib/ 下任何库代码，不改变 PaperTrail 的记录行为。
#   * 只在审计进程内对 PaperTrail::Version#save! 做“只读观测”（prepend 包装，
#     记录后原样 super），并在脚本侧保存各来源的输入台账。
#   * 三层证据分开落盘:
#       层1 来源提供值 : audit/out/source_ledger.json   (场景代码设置了什么)
#       层2 持久化边界 : audit/out/persistence_trace.json (PT 组装 data 并 save! 时的快照)
#       层3 表内实际值 : audit/out/db_dump.json         (另开 sqlite3 直连只读查询)
#   * 生成 audit/out/reconciliation.md / reconciliation.json 核对报告与断言。
# =============================================================================

require "rbconfig"

AUDIT_DIR = File.expand_path(".", __dir__)
REPO_ROOT = File.expand_path("..", AUDIT_DIR)
AUDIT_GEMHOME = File.join(AUDIT_DIR, "gemhome")
FEED_GEMHOME = File.join(REPO_ROOT, ".feedback", "vendor", "ruby", "4.0.0")
DB_PATH = File.join(AUDIT_DIR, "data", "approval_attribution.sqlite3")
OUT_DIR = File.join(AUDIT_DIR, "out")

# --- 自举: 让 RubyGems 在启动时就能发现 audit/gemhome 里的预编译 sqlite3 与
#     .feedback/vendor 里的 ActiveRecord 等 gem 规格（规格索引在启动时建立，
#     进程内改 Gem.paths 太晚）。 -------------------------------------------------
unless ENV["PT_ATTRIBUTION_AUDIT_BOOT"] == "1"
  ENV["GEM_PATH"] = [AUDIT_GEMHOME, FEED_GEMHOME, ENV["GEM_PATH"]].compact
                                                 .join(File::PATH_SEPARATOR)
  # 路径含中文：最小化环境缺少 LANG 时，RubyGems 会在路径拼接处遇到编码冲突，
  # 在重执行前补一个可用的 UTF-8 locale，使子进程启动即按 UTF-8 处理路径。
  if ENV["LANG"].to_s.empty? && ENV["LC_ALL"].to_s.empty?
    available = begin
      `locale -a 2>/dev/null`.to_s.split
    rescue StandardError
      []
    end
    ENV["LANG"] = available.find { |loc| loc == "C.UTF-8" } ||
                  available.find { |loc| loc =~ /en_US\.UTF-8/i } ||
                  "en_US.UTF-8"
  end
  ENV["PT_ATTRIBUTION_AUDIT_BOOT"] = "1"
  exec(RbConfig.ruby, __FILE__, *ARGV)
end

$LOAD_PATH.unshift(File.join(REPO_ROOT, "lib"))

require "json"
require "fileutils"
require "sqlite3"
require "active_record"
require "paper_trail"
require "active_support/testing/time_helpers"

RUN_REAL_STARTED_AT = Time.now.utc.iso8601
FICTIONAL_CLOCK = Time.utc(2026, 11, 20, 9, 0, 0)

# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def json_safe(value)
  case value
  when Time, Date, DateTime
    value.utc.iso8601
  when Hash
    value.each_with_object({}) { |(k, v), h| h[k.to_s] = json_safe(v) }
  when Array
    value.map { |v| json_safe(v) }
  else
    value
  end
end

def write_json(path, object)
  File.write(path, JSON.pretty_generate(json_safe(object)))
end

def md_escape(text)
  text.to_s.gsub("|", "\\|").gsub("\n", " ")
end

CHECKS = []

def check(name, condition, detail = nil)
  CHECKS << { name: name, pass: !!condition, detail: detail.to_s }
  flag = condition ? "PASS" : "FAIL"
  puts format("[%s] %s%s", flag, name, detail ? "  (#{detail})" : "")
  condition
end

# 层2: Version#save! 边界的只读观测器（不改变任何写入值与行为）。
module AuditTrace
  RECORDS = []
  MUTEX = Mutex.new

  def self.capture(version)
    attrs = version.attributes.slice(
      "id", "item_type", "item_id", "event", "whodunnit",
      "actor_label", "model_meta_tag", "request_id", "request_channel",
      "client_ip", "created_at"
    )
    ci = PaperTrail.request.controller_info
    {
      captured_at_fictional: Time.now.utc.iso8601,
      attributes_before_save: json_safe(attrs),
      live_request: {
        whodunnit: PaperTrail.request.whodunnit,
        controller_info: ci ? json_safe(ci) : nil,
        request_store_paper_trail_keys: (RequestStore.store[:paper_trail] || {}).keys.map(&:to_s)
      },
      save_result: nil
    }
  end

  def self.finish(record, version)
    record[:save_result] = { id: version.id, persisted: version.persisted? }
    MUTEX.synchronize { RECORDS << record }
  end
end

module VersionSaveTrace
  def save!(*args, &block)
    record = AuditTrace.capture(self)
    super
    AuditTrace.finish(record, self)
  end
end

# 虚构后台任务: 模拟 Sidekiq/作业进程中的审批自动核准（无 HTTP 请求作用域）。
class ApprovalAutoTransitionJob
  JOB_CLASS = "ApprovalAutoTransitionJob"

  def perform(approval_id, batch:)
    approval = Approval.find(approval_id)
    approval.update!(
      status: "approved",
      decision_note: "后台自动核准（批次 #{batch}）：满足小额免审策略"
    )
  end
end

# ---------------------------------------------------------------------------
# 1. 建库: SQLite + 审批表 + PaperTrail versions 表（含两个归因元数据列）
# ---------------------------------------------------------------------------
FileUtils.mkdir_p(File.dirname(DB_PATH))
FileUtils.mkdir_p(OUT_DIR)
[DB_PATH, "#{DB_PATH}-journal", "#{DB_PATH}-wal", "#{DB_PATH}-shm"].each do |path|
  File.delete(path) if File.exist?(path)
end

ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: DB_PATH)
ActiveRecord::Base.logger = nil

ActiveRecord::Schema.define do
  create_table :approvals do |t|
    t.string :code,            null: false
    t.string :title
    t.string :status,          null: false
    t.string :approver_id
    t.string :approver_name
    t.string :decision_note
    t.datetime :created_at,    null: false
    t.datetime :updated_at,    null: false
  end

  create_table :versions do |t|
    t.string  :item_type
    t.integer :item_id
    t.string  :event
    t.string  :whodunnit                 # PaperTrail 官方操作者列: 唯一来源 PaperTrail.request.whodunnit
    t.text    :object                    # 变更前快照（库默认 YAML 序列化）
    t.text    :object_changes            # 变更对（库默认 YAML 序列化）
    # --- 归因核对专用元数据列（键必须与 versions 列对应，见 Events::Base 校验）---
    t.string  :actor_label               # 碰撞字段: 模型 meta 与外层 controller_info 同时提供、显示值相同
    t.string  :model_meta_tag            # 仅模型 meta 提供的标记
    t.string  :request_id                # 仅 controller_info 提供
    t.string  :request_channel           # 仅 controller_info 提供
    t.string  :client_ip                 # 仅 controller_info 提供
    t.datetime :created_at
  end
  add_index :versions, %i[item_type item_id]
  add_index :approvals, :code, unique: true
end

class Approval < ActiveRecord::Base
  self.table_name = "approvals"

  # 保留库原有记录行为；meta 声明即“模型声明的元数据来源”。
  # actor_label 是本次核对的碰撞字段: 解析审批单自身登记的归属人姓名。
  has_paper_trail(
    meta: {
      actor_label: ->(record) { record.approver_name },
      model_meta_tag: "Approval#has_paper_trail(meta).actor_label<-approver_name"
    }
  )
end

PaperTrail::Version.prepend(VersionSaveTrace)

# 固定虚构时钟，保证报告时间戳可复跑（不影响任何归因取值）。
clock_keeper = Object.new
clock_keeper.extend(ActiveSupport::Testing::TimeHelpers)
clock_keeper.freeze_time(FICTIONAL_CLOCK)

LEDGER = {
  run: {
    started_at_real: RUN_REAL_STARTED_AT,
    fictional_clock: FICTIONAL_CLOCK.utc.iso8601,
    ruby: RUBY_VERSION,
    ruby_platform: RUBY_PLATFORM,
    sqlite3_gem: SQLite3::VERSION,
    sqlite_driver: SQLite3::SQLITE_VERSION,
    activerecord: ActiveRecord::VERSION::STRING,
    paper_trail: PaperTrail::VERSION::STRING,
    db_path: DB_PATH,
    rerun_command: "bash audit/run.sh",
    library_source: File.join(REPO_ROOT, "lib", "paper_trail.rb"),
    behavior_note: "未修改 PaperTrail 源码；仅 prepend 只读 save! 观测器；未改任何 PT 配置。"
  },
  scenarios: [],
  merge_probes: [],
  checks: CHECKS
}

def resolve_model_meta(record)
  Approval.paper_trail_options[:meta].each_with_object({}) do |(key, value), out|
    out[key.to_s] =
      if value.respond_to?(:call)
        { source: "model_meta_proc", declaration: "has_paper_trail(meta: #{key}: ->(approval) { approval.approver_name })",
          resolved_value: value.call(record) }
      elsif value.is_a?(Symbol)
        { source: "model_meta_method", declaration: "has_paper_trail(meta: #{key}: :#{value})",
          resolved_value: record.send(value) }
      else
        { source: "model_meta_scalar", declaration: "has_paper_trail(meta: #{key}: #{value.inspect})",
          resolved_value: value }
      end
  end
end

# ---------------------------------------------------------------------------
# 2. 植入虚构审批记录（播种阶段关闭 PT，避免 create 版本干扰“状态改动”核对）
# ---------------------------------------------------------------------------
SEED_APPROVALS = [
  { code: "APV-20261120-1001", title: "季度采购预算审批",       status: "submitted",
    approver_id: "u-linlan", approver_name: "林岚" },
  { code: "APV-20261120-1002", title: "跨部门数据共享申请",   status: "submitted",
    approver_id: "u-linlan", approver_name: "林岚" },
  { code: "APV-20261120-1003", title: "合同用印审批（回滚演练）", status: "submitted",
    approver_id: "u-linlan", approver_name: "林岚" },
  { code: "APV-20261120-1004", title: "差旅报销自动核准（后台任务）", status: "submitted",
    approver_id: "u-linlan", approver_name: "林岚" }
].freeze

PaperTrail.request(enabled: false) do
  SEED_APPROVALS.each { |attrs| Approval.create!(attrs) }
end

def approval_by_code(code)
  Approval.find_by!(code: code)
end

# ---------------------------------------------------------------------------
# 3. 场景 S1 —— 普通更新: HTTP 请求作用域设置 whodunnit + 控制器元数据
#    模型 meta 的 actor_label 与请求 controller_info 的 actor_label 同值。
# ---------------------------------------------------------------------------
s1_code = "APV-20261120-1001"
s1_controller_info = {
  actor_label: "林岚",
  request_channel: "http-request",
  request_id: "req-20261120-1001",
  client_ip: "10.20.3.11"
}.freeze
a1 = approval_by_code(s1_code)
s1 = {
  id: "S1", title: "普通更新：HTTP 请求作用域内核准审批", coverage: "normal_update",
  approval_code: s1_code, approval_id: a1.id,
  context: { kind: "http_request", pid: Process.pid, thread_id: Thread.current.object_id,
            simulated_entry: "ApplicationController#update_approval (before_action 已设置 PT 请求变量)" },
  sources_provided: {
    request_whodunnit: { channel: "PaperTrail.request.whodunnit", value: "林岚",
                         note: "控制器 user_for_paper_trail 的虚构结果（直接以姓名作为 whodunnit）" },
    controller_info: { channel: "PaperTrail.request.controller_info", value: s1_controller_info },
    model_meta: resolve_model_meta(a1)
  },
  scope_observations: [], outcome: {}
}
LEDGER[:scenarios] << s1

PaperTrail.request(whodunnit: "林岚", controller_info: s1_controller_info) do
  s1[:scope_observations] << { point: "inside_request_block",
                                whodunnit_live: PaperTrail.request.whodunnit,
                                controller_info_live: PaperTrail.request.controller_info }
  a1.update!(status: "approved",
             decision_note: "审批专员林岚在请求 req-20261120-1001 中核准季度采购预算")
end
s1[:outcome][:approval_status_after_commit] = approval_by_code(s1_code).status

# ---------------------------------------------------------------------------
# 4. 场景 S2 —— 嵌套请求作用域内更新:
#    外层请求提供 whodunnit=林岚 与 controller_info（含碰撞字段 actor_label=林岚）；
#    内层服务作用域只切换 whodunnit=沈策，不覆盖 controller_info。
# ---------------------------------------------------------------------------
s2_code = "APV-20261120-1002"
s2_outer_info = {
  actor_label: "林岚",
  request_channel: "http-outer",
  request_id: "req-20261120-1002",
  client_ip: "10.20.3.12"
}.freeze
a2 = approval_by_code(s2_code)
s2 = {
  id: "S2", title: "嵌套请求作用域：内层代审服务切换 whodunnit，外层控制器元数据保留",
  coverage: "nested_request_scope", approval_code: s2_code, approval_id: a2.id,
  context: { kind: "nested_request_scope", pid: Process.pid, thread_id: Thread.current.object_id,
             simulated_entry: "审批控制器 -> DelegatedApprovalService -> PaperTrail.request 内层块" },
  sources_provided: {
    outer_request_whodunnit: { channel: "PaperTrail.request.whodunnit (outer)", value: "林岚" },
    outer_controller_info: { channel: "PaperTrail.request.controller_info (outer)", value: s2_outer_info },
    inner_request_whodunnit: { channel: "PaperTrail.request.whodunnit (inner)", value: "沈策",
                               note: "内层仅传 whodunnit，未传 controller_info" },
    inner_controller_info: { channel: "PaperTrail.request.controller_info (inner)", value: nil,
                             note: "内层未设置该键；Request.with 按选项键 merge，store 中其余键保留" },
    model_meta: resolve_model_meta(a2)
  },
  scope_observations: [], outcome: {}
}
LEDGER[:scenarios] << s2

PaperTrail.request(whodunnit: "林岚", controller_info: s2_outer_info) do
  s2[:scope_observations] << { point: "outer_block_inside",
                                whodunnit_live: PaperTrail.request.whodunnit,
                                controller_info_live: PaperTrail.request.controller_info }
  PaperTrail.request(whodunnit: "沈策") do
    s2[:scope_observations] << { point: "inner_block_inside",
                                 whodunnit_live: PaperTrail.request.whodunnit,
                                 controller_info_live: PaperTrail.request.controller_info,
                                 controller_info_origin: "outer_store_key_preserved_by_key_level_merge" }
    a2.update!(status: "approved",
               decision_note: "嵌套服务上下文：主管沈策代审；外层请求的 controller_info 仍在作用域内")
  end
  s2[:scope_observations] << { point: "after_inner_block_outer_restored",
                                whodunnit_live: PaperTrail.request.whodunnit,
                                controller_info_live: PaperTrail.request.controller_info }
end
s2[:scope_observations] << { point: "after_outer_block_baseline",
                              whodunnit_live: PaperTrail.request.whodunnit,
                              controller_info_live: PaperTrail.request.controller_info }
s2[:outcome][:approval_status_after_commit] = approval_by_code(s2_code).status

# ---------------------------------------------------------------------------
# 5. 场景 S3 —— 会回滚的更新: 同事务内先 update（PT 已在 after_update 写版本）
#    再抛异常；审批与版本插入一并回滚，versions 表不留行。
# ---------------------------------------------------------------------------
s3_code = "APV-20261120-1003"
s3_controller_info = {
  actor_label: "林岚",
  request_channel: "http-request",
  request_id: "req-20261120-1003",
  client_ip: "10.20.3.13"
}.freeze
a3 = approval_by_code(s3_code)
s3 = {
  id: "S3", title: "回滚更新：事务内更新审批后模拟网关失败", coverage: "rolled_back_update",
  approval_code: s3_code, approval_id: a3.id,
  context: { kind: "rolled_back_transaction", pid: Process.pid, thread_id: Thread.current.object_id,
             simulated_entry: "ApprovalController#approve -> Approval.transaction { ...; raise }" },
  sources_provided: {
    request_whodunnit: { channel: "PaperTrail.request.whodunnit", value: "林岚" },
    controller_info: { channel: "PaperTrail.request.controller_info", value: s3_controller_info },
    model_meta: resolve_model_meta(a3)
  },
  scope_observations: [], outcome: {}
}
LEDGER[:scenarios] << s3

rollback_error = nil
PaperTrail.request(whodunnit: "林岚", controller_info: s3_controller_info) do
  begin
    Approval.transaction do
      a3.reload
      a3.update!(status: "approved", decision_note: "回滚演练：下游审批网关超时")
      s3[:outcome][:status_visible_inside_transaction] = a3.status
      raise StandardError, "模拟下游审批网关超时（虚构回滚触发器）"
    end
  rescue StandardError => e
    rollback_error = e
  end
end
s3[:outcome][:raised_error_class] = rollback_error&.class&.name
s3[:outcome][:raised_error_message] = rollback_error&.message
s3[:outcome][:approval_status_after_rollback] = approval_by_code(s3_code).status
s3[:outcome][:version_count_via_ar] = PaperTrail::Version
  .where(item_type: "Approval", item_id: a3.id).count

# ---------------------------------------------------------------------------
# 6. 场景 S4 —— 后台任务: 新线程（RequestStore 线程局部 = 独立执行上下文），
#    不设置任何 PaperTrail 请求变量；归因名称仅来自模型声明的 meta。
# ---------------------------------------------------------------------------
s4_code = "APV-20261120-1004"
job_batch = "JOB-BATCH-20261120-7781"
a4 = approval_by_code(s4_code)
s4 = {
  id: "S4", title: "后台任务更新：无请求作用域，操作者名称由模型 meta 回显",
  coverage: "background_job_model_meta", approval_code: s4_code, approval_id: a4.id,
  context: { kind: "background_job_thread", pid: Process.pid, job_class: ApprovalAutoTransitionJob::JOB_CLASS,
             job_batch: job_batch, thread_id: nil,
             simulated_entry: "调度器触发 ApprovalAutoTransitionJob#perform（无 HTTP/控制器）" },
  sources_provided: {
    request_whodunnit: { channel: "PaperTrail.request.whodunnit", value: nil,
                         note: "后台任务未设置；RequestStore 在新线程中为空" },
    controller_info: { channel: "PaperTrail.request.controller_info", value: nil,
                       note: "后台任务无控制器元数据" },
    model_meta: resolve_model_meta(a4)
  },
  scope_observations: [], outcome: {}
}
LEDGER[:scenarios] << s4

job_result = nil
job_thread = Thread.new do
  begin
    context_before = {
      whodunnit: PaperTrail.request.whodunnit,
      controller_info: PaperTrail.request.controller_info,
      request_store_object_id: RequestStore.store.object_id
    }
    job = ApprovalAutoTransitionJob.new
    job.perform(a4.id, batch: job_batch)
    { ok: true, thread_id: Thread.current.object_id, context_before: context_before }
  rescue StandardError => e
    { ok: false, error_class: e.class.name, error_message: e.message, thread_id: Thread.current.object_id }
  end
end
job_result = job_thread.value
s4[:context][:thread_id] = job_result[:thread_id]
s4[:scope_observations] << { point: "job_thread_before_perform",
                             whodunnit_live: job_result[:context_before]&.dig(:whodunnit),
                             controller_info_live: job_result[:context_before]&.dig(:controller_info),
                             request_store_object_id: job_result[:context_before]&.dig(:request_store_object_id) }
s4[:outcome] = { job_ok: job_result[:ok],
                 error_class: job_result[:error_class],
                 error_message: job_result[:error_message],
                 approval_status_after_commit: approval_by_code(s4_code).status }

# ---------------------------------------------------------------------------
# 7. 合并顺序探针: 直接调用真实 Events::Update#data（只组装、不落库），
#    实证“模型 meta 先写、controller_info 后 merge 覆盖”的顺序与同值碰撞。
# ---------------------------------------------------------------------------
# 探针必须在请求作用域“之内”调用 Events::Update#data，否则 with 块退出时
# RequestStore 已恢复基线，控制器元数据不会进入组装结果。
def probe_data_under(controller_info)
  probe = Approval.new(code: "PROBE-MERGE-ORDER", title: "合并顺序探针（不落库）",
                       status: "submitted", approver_name: "林岚")
  event = PaperTrail::Events::Update.new(probe, false, false, nil)
  if controller_info.nil?
    event.data
  else
    PaperTrail.request(controller_info: controller_info) { event.data }
  end
end

probe_slice = lambda do |data|
  data.slice(:whodunnit, :actor_label, :model_meta_tag, :request_id, :request_channel, :client_ip)
      .transform_keys(&:to_s)
end

p1 = probe_slice.call(probe_data_under(nil))
p2 = probe_slice.call(probe_data_under(actor_label: "林岚"))
p3 = probe_slice.call(probe_data_under(actor_label: "周砚-控制器异值覆盖"))
LEDGER[:merge_probes] = [
  { id: "P1", label: "仅模型 meta（无 controller_info）", assembled_data: json_safe(p1),
    interpretation: "actor_label 由模型 proc 解析 approver_name 得到『林岚』" },
  { id: "P2", label: "模型 + 控制器同值碰撞", assembled_data: json_safe(p2),
    interpretation: "两路均为『林岚』；merge 后值相同，版本列本身无法区分提供者" },
  { id: "P3", label: "模型与控制器异值（控制器后合并）", assembled_data: json_safe(p3),
    interpretation: "最终 actor_label 为控制器值，实证 Events::Base#merge_metadata_from_controller_into 的 data.merge 覆盖模型值" }
]

clock_keeper.unfreeze_time

# ---------------------------------------------------------------------------
# 8. 层3: 另开独立 sqlite3 直连，读取实际写入版本表/审批表的值
#    （不经过 ActiveRecord，避免 ORM 缓存或序列化层干扰）。
# ---------------------------------------------------------------------------
raw_db = SQLite3::Database.new(DB_PATH)
raw_db.results_as_hash = true
version_rows = raw_db.execute(<<~SQL).map { |row| row.transform_keys(&:to_s) }
  SELECT id, item_type, item_id, event, whodunnit, actor_label, model_meta_tag,
         request_id, request_channel, client_ip,
         length(object) AS object_yaml_length,
         substr(object_changes, 1, 300) AS object_changes_head,
         created_at
  FROM versions ORDER BY id
SQL
approval_rows = raw_db.execute(<<~SQL).map { |row| row.transform_keys(&:to_s) }
  SELECT id, code, title, status, approver_id, approver_name, decision_note,
         created_at, updated_at
  FROM approvals ORDER BY id
SQL
raw_db.close

db_dump = { queried_at_real: Time.now.utc.iso8601, db_path: DB_PATH,
           versions: version_rows, approvals: approval_rows }
write_json(File.join(OUT_DIR, "db_dump.json"), db_dump)
write_json(File.join(OUT_DIR, "persistence_trace.json"), AuditTrace::RECORDS)

code_by_id = approval_rows.each_with_object({}) { |r, h| h[r["id"].to_i] = r["code"] }
versions_by_code = version_rows.each_with_object({}) do |row, hash|
  code = code_by_id[row["item_id"].to_i]
  hash[code] = row if code
end

# ---------------------------------------------------------------------------
# 9. 断言核对（任一失败则脚本以非零码退出，便于 CI/重跑校验）
# ---------------------------------------------------------------------------
puts "\n== 归因核对断言 =="
check("SQLite 库文件已生成且含 4 条虚构审批", approval_rows.size == 4, "approvals=#{approval_rows.size}")
check("versions 表实际只有 3 条版本（S1/S2/S4；S3 已回滚；播种 create 已关闭）",
      version_rows.size == 3, "versions=#{version_rows.size} ids=#{version_rows.map { |r| r['id'] }.inspect}")

v1 = versions_by_code[s1_code]
check("S1 版本存在且 event=update", v1 && v1["event"] == "update", v1&.slice("id", "event").inspect)
check("S1 实际 whodunnit=林岚（请求作用域唯一来源）", v1 && v1["whodunnit"] == "林岚", "whodunnit=#{v1&.[]("whodunnit").inspect}")
check("S1 碰撞列 actor_label 实际=林岚", v1 && v1["actor_label"] == "林岚", "actor_label=#{v1&.[]("actor_label").inspect}")
check("S1 控制器专属列 request_id/channel/ip 均落库",
      v1 && v1["request_id"] == "req-20261120-1001" &&
        v1["request_channel"] == "http-request" && v1["client_ip"] == "10.20.3.11",
      v1&.slice("request_id", "request_channel", "client_ip").inspect)
check("S1 模型专属标记 model_meta_tag 落库", v1 && v1["model_meta_tag"].to_s.start_with?("Approval#"),
      "model_meta_tag=#{v1&.[]("model_meta_tag").inspect}")

v2 = versions_by_code[s2_code]
check("S2 版本存在", !!v2, v2&.slice("id").inspect)
check("S2 实际 whodunnit=沈策（最内层嵌套作用域生效）", v2 && v2["whodunnit"] == "沈策",
      "whodunnit=#{v2&.[]("whodunnit").inspect}")
check("S2 碰撞列 actor_label=林岚（外层 controller_info/模型同值）", v2 && v2["actor_label"] == "林岚",
      "actor_label=#{v2&.[]("actor_label").inspect}")
check("S2 外层控制器元数据键保留并落库（request_id 仍为外层 req-1002）",
      v2 && v2["request_id"] == "req-20261120-1002" && v2["request_channel"] == "http-outer",
      v2&.slice("request_id", "request_channel").inspect)
inner_obs = s2[:scope_observations].find { |o| o[:point] == "inner_block_inside" }
check("S2 内层回调瞬间 controller_info 仍是外层哈希内容",
      inner_obs && inner_obs[:controller_info_live] &&
        inner_obs[:controller_info_live][:request_id] == "req-20261120-1002",
      inner_obs&.dig(:controller_info_live, :request_id).inspect)
restored = s2[:scope_observations].find { |o| o[:point] == "after_inner_block_outer_restored" }
check("S2 内层块退出后外层 whodunnit 恢复为林岚", restored && restored[:whodunnit_live] == "林岚",
      restored&.fetch(:whodunnit_live, nil).inspect)
baseline = s2[:scope_observations].find { |o| o[:point] == "after_outer_block_baseline" }
check("S2 外层块退出后请求作用域回到基线（whodunnit=nil）",
      baseline && baseline[:whodunnit_live].nil? && baseline[:controller_info_live].nil?,
      { whodunnit: baseline&.[]("whodunnit_live"), ci: baseline&.[]("controller_info_live") }.inspect)

a3_row = approval_rows.find { |r| r["code"] == s3_code }
check("S3 回滚后审批状态仍为 submitted", a3_row && a3_row["status"] == "submitted",
      "status=#{a3_row&.[]("status").inspect}")
check("S3 versions 表无该审批的任何版本行（同事务回滚）", versions_by_code[s3_code].nil?,
      "versions_for_#{s3_code}=#{versions_by_code[s3_code].inspect}")
s3_trace = AuditTrace::RECORDS.find { |r| r[:attributes_before_save]["item_id"] == a3.id }
s3_trace_save_id = s3_trace&.dig(:save_result, :id)
id_reused_by_other_row = s3_trace_save_id &&
  version_rows.any? { |r| r["id"] == s3_trace_save_id && r["item_id"].to_i != a3.id }
check("S3 边界观测到一次 save! 尝试且当时已持久化（随后随事务回滚；rowid 可被后续版本复用）",
      s3_trace && s3_trace[:save_result] && s3_trace[:save_result][:persisted] == true &&
        version_rows.none? { |r| r["item_id"].to_i == a3.id },
      "trace_save=#{s3_trace&.dig(:save_result).inspect}; 回滚后同 id 被其他记录复用=#{id_reused_by_other_row}")

v4 = versions_by_code[s4_code]
check("S4 后台任务版本存在", !!v4, v4&.slice("id").inspect)
check("S4 实际 whodunnit 为 NULL（后台任务无请求操作者）", v4 && v4["whodunnit"].nil?,
      "whodunnit=#{v4&.[]("whodunnit").inspect}")
check("S4 actor_label=林岚 且仅由模型 meta 提供（控制器列全空）",
      v4 && v4["actor_label"] == "林岚" && v4["model_meta_tag"].to_s.start_with?("Approval#") &&
        v4["request_id"].nil? && v4["request_channel"].nil? && v4["client_ip"].nil?,
      v4&.slice("whodunnit", "actor_label", "model_meta_tag", "request_id", "request_channel", "client_ip").inspect)
s4_trace = AuditTrace::RECORDS.find { |r| r[:attributes_before_save]["item_id"] == a4.id }
check("S4 save! 边界快照记录 live whodunnit=nil 且 controller_info=nil",
      s4_trace && s4_trace[:live_request][:whodunnit].nil? &&
        s4_trace[:live_request][:controller_info].nil?,
      s4_trace&.dig(:live_request).inspect)

surviving_traces = AuditTrace::RECORDS.reject { |r|
  r[:attributes_before_save]["item_id"] == a3.id
}
trace_mismatches = surviving_traces.count do |trace|
  row = version_rows.find { |r| r["id"] == trace[:save_result][:id] }
  next true unless row
  %w[whodunnit actor_label model_meta_tag request_id request_channel client_ip].any? do |col|
    row[col].to_s != trace[:attributes_before_save][col].to_s &&
      !(row[col].nil? && trace[:attributes_before_save][col].nil?)
  end
end
check("层2 save! 边界快照与层3 表内实际值逐列一致（3 条存活版本）", trace_mismatches.zero? && surviving_traces.size == 3,
      "traces=#{surviving_traces.size} mismatches=#{trace_mismatches}")

check("合并探针 P1 模型单独产出 actor_label=林岚", p1["actor_label"] == "林岚", p1.inspect)
check("合并探针 P2 同值碰撞后仍为林岚", p2["actor_label"] == "林岚", p2.inspect)
check("合并探针 P3 控制器异值覆盖模型值", p3["actor_label"] == "周砚-控制器异值覆盖", p3.inspect)

failed_checks = CHECKS.reject { |c| c[:pass] }

# ---------------------------------------------------------------------------
# 10. 生成 reconciliation.json 与 reconciliation.md
# ---------------------------------------------------------------------------
CONCLUSIONS = {
  "S1" => {
    headline: "可确认执行上下文，也可确认责任方（请求操作者 林岚）",
    context: "HTTP 请求 #{s1_controller_info[:request_id]}；request_channel/client_ip 等控制器列与来源台账一致落库。",
    actor: "versions.whodunnit 实际值=『林岚』。该列在库代码中唯一来源是 Events::Update#data 里的 PaperTrail.request.whodunnit（lib/paper_trail/events/update.rb:30），与台账输入、save! 边界快照三方一致。",
    field_provider: "碰撞列 actor_label 由模型 meta（proc 读 approver_name）与 controller_info 同时提供且同值；表内值本身不能区分来源。按 merge 顺序（先模型赋值 base.rb:206-209，后控制器 data.merge 覆盖 base.rb:197-200），回调瞬间的有效最终提供方是请求控制器；模型独立产出同值。",
    uncertainty: "无关键缺口：在本核对的来源台账+边界快照证据下，责任人为虚构审批专员 林岚（u-linlan）。"
  },
  "S2" => {
    headline: "可确认嵌套作用域语义；跨列名称不一致揭示“同名”假象",
    context: "外层 HTTP 请求 req-20261120-1002 内开启内层服务作用域；作用域进出的 whodunnit/controller_info 恢复均有观测断言。",
    actor: "versions.whodunnit 实际值=『沈策』，即最内层 PaperTrail.request(whodunnit:) 的值（Request.with 键级 merge，lib/paper_trail/request.rb:80-88、115-119）。",
    field_provider: "actor_label=『林岚』与 request_id=req-...1002 来自外层 controller_info：内层只覆盖 :whodunnit，未覆盖 :controller_info，store 中外层哈希在回调时仍生效；模型 meta 同值碰撞。",
    uncertainty: "该行证明 meta 显示名（林岚）与 PT 官方操作者（沈策）可以不同；排查时若只看名称类列会把代审动作错误归给外层的林岚。"
  },
  "S3" => {
    headline: "回滚更新：版本行不存在，不能归因",
    context: "事务内 update 成功并在 after_update 中组装/插入版本（trace 有 save! 记录），随后显式 raise。",
    actor: "审批 UPDATE 与 Version INSERT 处于同一 SQLite 事务；异常导致 ROLLBACK，approvals.status 回到 submitted，versions 无 A-1003 行。PT 的 after_rollback 仅 versions.reset（lib/paper_trail/model_config.rb:114 → lib/paper_trail/record_trail.rb:18）。",
    field_provider: "来源台账记录了该次尝试设置的 whodunnit=林岚 与控制器元数据，但它们没有进入版本表；台账是操作意图证据，不是版本证据。",
    uncertainty: "对一次已回滚的改动，不存在 PaperTrail 版本，任何“操作者”归因都不成立；不得用日志/台账中的尝试冒充版本记录。"
  },
  "S4" => {
    headline: "只能确认执行上下文（后台任务）与字段的模型来源；自然人责任人资料不足，不能确定",
    context: "独立线程运行 ApprovalAutoTransitionJob（批次 #{job_batch}，pid=#{Process.pid}，thread=#{job_result[:thread_id]}）；线程内 RequestStore 为空，回调边界快照 live whodunnit=nil、controller_info=nil。",
    actor: "versions.whodunnit 实际为 NULL——PaperTrail 没有为这次写入记录官方操作者。版本行里的『林岚』位于 actor_label 元数据列，语义是审批单 approvals.approver_name 的回显（模型 meta proc），不是执行时认证的身份。",
    field_provider: "actor_label 的唯一实际来源是模型声明的 meta（resolve_model_meta 与合并探针 P1 一致；控制器侧为空）。即“提供字段的一方”是模型/记录映射规则，而非某个在执行上下文中自证身份的人。",
    uncertainty: "真实事故中若缺少作业调度日志、任务运行身份或队列消息元数据，无法从 versions 表确定后台任务代表哪个自然人运行；把 actor_label 的同名『林岚』当作操作者，正是题目所述“两个版本显示同一操作者名称”的误判来源。本虚构核对借助独立台账只能确认执行上下文是该后台任务批次。"
  }
}.freeze

reconciliation = {
  generated_at_real: Time.now.utc.iso8601,
  environment: LEDGER[:run].except(:scenarios, :merge_probes, :checks),
  layer_definition: {
    layer1_sources: "各来源（请求 whodunnit / controller_info / 模型 meta 声明与解析值）在场景代码中被设置或声明的值——source_ledger.json",
    layer2_boundary: "PaperTrail 事件回调组装出的 Version 属性与 save! 前瞬间的请求作用域实时值——persistence_trace.json",
    layer3_table: "用独立 sqlite3 连接从 SQLite 版本表/审批表直读的实际持久化行——db_dump.json"
  },
  rows_by_code: versions_by_code,
  checks: CHECKS,
  conclusions: CONCLUSIONS,
  merge_probes: LEDGER[:merge_probes]
}
write_json(File.join(OUT_DIR, "reconciliation.json"), reconciliation)

# --- Markdown 报告 -----------------------------------------------------------
md = +""
md << "# PaperTrail 审批状态改动 · 归因核对报告\n\n"
md << "- 生成时间（真实时钟）: #{reconciliation[:generated_at_real]}\n"
md << "- 虚构业务时钟: #{LEDGER[:run][:fictional_clock]}（脚本内冻结，仅用于时间戳可复跑）\n"
md << "- 运行环境: Ruby #{RUBY_VERSION} (#{RUBY_PLATFORM}) / ActiveRecord #{ActiveRecord::VERSION::STRING} / PaperTrail #{PaperTrail::VERSION::STRING} / sqlite3 gem #{SQLite3::VERSION}（驱动 SQLite #{SQLite3::SQLITE_VERSION}）\n"
md << "- 数据库: `#{DB_PATH.sub(REPO_ROOT + "/", "")}`\n"
md << "- 复跑命令: `bash audit/run.sh`（幂等：每次删除并重建 SQLite 库与 out/ 产物）\n"
md << "- 库行为: 直接加载仓库 `lib/` 真实源码；未修改 PaperTrail；仅在审计进程内对 `PaperTrail::Version#save!` 加只读观测。\n\n"

md << "## 一、结论速览\n\n"
md << "题目现场被还原为四条相互独立的虚构审批记录（每条记录一个场景，来源台账与版本行逐一对照）：\n\n"
md << "| 场景 | 审批单 | 覆盖形态 | 版本表 whodunnit（实际） | actor_label（实际） | 归因判定 |\n"
md << "| --- | --- | --- | --- | --- | --- |\n"
[
  ["S1", s1_code, "普通更新（HTTP 请求）", v1&.[]("whodunnit"), v1&.[]("actor_label"), CONCLUSIONS["S1"][:headline]],
  ["S2", s2_code, "嵌套请求作用域内更新", v2&.[]("whodunnit"), v2&.[]("actor_label"), CONCLUSIONS["S2"][:headline]],
  ["S3", s3_code, "会回滚的更新", "—（无版本行）", "—", CONCLUSIONS["S3"][:headline]],
  ["S4", s4_code, "后台任务（模型 meta）", "NULL", v4&.[]("actor_label"), CONCLUSIONS["S4"][:headline]]
].each do |row|
  md << "| #{row[0]} | `#{row[1]}` | #{row[2]} | #{md_escape(row[3] || "NULL")} | #{md_escape(row[4])} | #{md_escape(row[5])} |\n"
end
md << "\n关键对照：S1 与 S4 的 `actor_label` 都显示『林岚』——S1 的 `whodunnit` 也是『林岚』（请求作用域权威操作者）；" \
       "S4 的 `whodunnit` 为 NULL，『林岚』只是模型 meta 从审批单 `approver_name` 回显的标签。" \
       "这就是“两个版本显示同一个操作者名称”的完整成因。\n\n"

md << "## 二、三层证据与实际写入版本表的值\n\n"
md << "### 层3：SQLite `versions` 表直读（独立 sqlite3 连接，不经 ORM）\n\n"
md << "| id | item_id | event | whodunnit | actor_label | model_meta_tag | request_id | request_channel | client_ip |\n"
md << "| -- | ------- | ----- | --------- | ----------- | -------------- | ---------- | --------------- | --------- |\n"
version_rows.each do | r |
  md << "| #{r["id"]} | #{r["item_id"]} | #{r["event"]} | #{md_escape(r["whodunnit"] || "NULL")} | #{md_escape(r["actor_label"])} " \
         "| #{md_escape(r["model_meta_tag"])} | #{md_escape(r["request_id"] || "NULL")} | #{md_escape(r["request_channel"] || "NULL")} " \
         "| #{md_escape(r["client_ip"] || "NULL")} |\n"
end
md << "\n`object_changes`（库默认 YAML 序列化）前 300 字符与 `object` 长度见 `audit/out/db_dump.json`。\n\n"
md << "### 审批表 `approvals` 直读\n\n"
md << "| id | code | status | approver_id | approver_name | decision_note |\n"
md << "| -- | ---- | ------ | ----------- | ------------- | ------------- |\n"
approval_rows.each do |r|
  md << "| #{r["id"]} | `#{r["code"]}` | #{r["status"]} | #{md_escape(r["approver_id"])} | #{md_escape(r["approver_name"])} | #{md_escape(r["decision_note"])} |\n"
end
md << "\n"

md << "### 层2：save! 边界观测（PT 组装 data 后、INSERT 前的只读快照）\n\n"
md << "| 尝试 | item_id | save 后 id/persisted | 快照 whodunnit | 实时 request.whodunnit | 实时 controller_info |\n"
md << "| ---- | ------- | -------------------- | -------------- | ---------------------- | -------------------- |\n"
AuditTrace::RECORDS.each_with_index do |t, i|
  attrs = t[:attributes_before_save]
  ci = t[:live_request][:controller_info]
  ci_text = ci ? ci.slice("request_id", "actor_label").map { |k, v| "#{k}=#{v}" }.join(", ") : "nil"
  md << "| T#{i + 1} | #{attrs["item_id"]} | #{t[:save_result][:id]}/#{t[:save_result][:persisted]} " \
         "| #{md_escape(attrs["whodunnit"] || "NULL")} | #{md_escape(t[:live_request][:whodunnit] || "NULL")} | #{md_escape(ci_text)} |\n"
end
s3_trace_index = AuditTrace::RECORDS.find_index { |t| t[:attributes_before_save]["item_id"] == a3.id }
s3_trace_rec = AuditTrace::RECORDS[s3_trace_index]
md << "\n其中 T#{s3_trace_index + 1}（S3）在回调瞬间 `save!` 已成功并拿到版本 id=#{s3_trace_rec&.dig(:save_result, :id)}（persisted=true），" \
       "但外层事务 ROLLBACK 后表中无 A-1003 的版本行；该 rowid 随后被 S4 版本复用（最终表 id 1/2/3 对应 S1/S2/S4）。" \
       "因此跨层关联必须用 `item_id`+场景编码，不能用版本自增 id 去配对回滚尝试。\n\n"

md << "### 层1：各来源提供的值（来源台账摘要）\n\n"
LEDGER[:scenarios].each do |s|
  md << "#### #{s[:id]} · #{s[:title]}\n\n"
  md << "- 覆盖形态: `#{s[:coverage]}`；审批单: `#{s[:approval_code]}`（id=#{s[:approval_id]}）；执行上下文: `#{s[:context][:kind]}`" \
         "#{s[:context][:job_class] ? "；作业=#{s[:context][:job_class]} 批次=#{s[:context][:job_batch]}" : ""}#{s[:context][:thread_id] ? "；线程=#{s[:context][:thread_id]}" : ""}\n"
  s[:sources_provided].each do |key, src|
    next unless src.is_a?(Hash) && src.key?(:value)
    md << "- 来源 `#{key}`（#{src[:channel]}）提供值: `#{JSON.generate(json_safe(src[:value]))}`"
    md << " — #{src[:note]}" if src[:note]
    md << "\n"
  end
  if s[:sources_provided][:model_meta]
    s[:sources_provided][:model_meta].each do |key, meta|
      md << "- 模型 meta `#{key}`: #{meta[:source]}；解析值=`#{meta[:resolved_value].inspect}`（#{meta[:declaration]}）\n"
    end
  end
  s[:scope_observations].each do |obs|
    ci = obs[:controller_info_live]
    md << "- 作用域观测 `#{obs[:point]}`: whodunnit=#{obs[:whodunnit_live].inspect}；" \
           "controller_info=#{ci ? JSON.generate(json_safe(ci)) : "nil"}"
    md << "（#{obs[:controller_info_origin]}）" if obs[:controller_info_origin]
    md << "\n"
  end
  md << "\n"
end

md << "## 三、元数据合并顺序探针（真实 `PaperTrail::Events::Update#data`，只组装不落库）\n\n"
md << "库路径: `lib/paper_trail/events/base.rb:189` `merge_metadata_into` 先调 " \
       "`merge_metadata_from_model_into`（`data[k] = model_metadatum(...)`，base.rb:206-209），" \
       "再调 `merge_metadata_from_controller_into`（`data.merge(metadata)`，base.rb:197-200）——**控制器元数据后合并，同名键覆盖模型值**。\n\n"
md << "| 探针 | 输入 | 组装出的 data[:actor_label] | 说明 |\n| --- | --- | --- | --- |\n"
LEDGER[:merge_probes].each do |p|
  md << "| #{p[:id]} | #{md_escape(p[:label])} | `#{md_escape(p[:assembled_data]["actor_label"])}` | #{md_escape(p[:interpretation])} |\n"
end
md << "\nP2 与 S1/S2 的碰撞情形一致：两路同值时，持久化列无法自证来源，必须结合作用域快照与来源台账；" \
       "P3 用异值证明覆盖顺序真实存在（探针值 `周砚-控制器异值覆盖` 从不写入数据库）。\n\n"

md << "## 四、逐场景归因核对结论\n\n"
CONCLUSIONS.each do |sid, c|
  scenario = LEDGER[:scenarios].find { |s| s[:id] == sid }
  md << "### #{sid} · #{scenario[:title]}\n\n"
  md << "- **判定**: #{c[:headline]}\n"
  md << "- 执行上下文: #{c[:context]}\n"
  md << "- 操作者通道（whodunnit）: #{c[:actor]}\n"
  md << "- 碰撞字段提供方: #{c[:field_provider]}\n"
  md << "- 资料边界: #{c[:uncertainty]}\n\n"
end

md << "## 五、自动化断言结果\n\n"
md << "| 结果 | 断言 | 细节 |\n| --- | --- | --- |\n"
CHECKS.each do |c|
  md << "| #{c[:pass] ? "✅ PASS" : "❌ FAIL"} | #{md_escape(c[:name])} | #{md_escape(c[:detail])} |\n"
end
md << "\n合计 #{CHECKS.size} 项，通过 #{CHECKS.count { |c| c[:pass] }} 项，失败 #{failed_checks.size} 项。\n\n"

md << "## 六、沿调用链的库代码索引（当前工作区源码，未改动）\n\n"
md << "1. 回调挂载: `lib/paper_trail/model_config.rb:68` `after_update` → `RecordTrail#record_update`；" \
       "`lib/paper_trail/model_config.rb:114` `after_rollback { paper_trail.clear_rolled_back_versions }`。\n"
md << "2. 版本编排与持久化: `lib/paper_trail/record_trail.rb:104` `record_update` → " \
       "`:222` `build_version_on_update`（`:247` `version_class.new(data)`）→ `:115` `version.save!`。\n"
md << "3. whodunnit 唯一来源: `lib/paper_trail/events/update.rb:30` `whodunnit: PaperTrail.request.whodunnit`；" \
       "访问器见 `lib/paper_trail/request.rb:107`（Proc 延迟求值）；存储为 RequestStore 线程局部 `lib/paper_trail/request.rb:129`。\n"
md << "4. 请求作用域保存/恢复: `lib/paper_trail/request.rb:80` `with`（`before = to_h` → `merge` → `ensure set(before)`）；" \
       "键级合并 `:115` `merge`。\n"
md << "5. 元数据合并顺序: `lib/paper_trail/events/base.rb:189` → 模型 `:206`（`:209` 赋值，支持标量/符号方法/Proc，`:218`）" \
       "→ 控制器 `:197`（`:200` `data.merge(metadata)` 覆盖）；保留键校验 `:181` 附近 `assert_metadatum_key_is_permitted`。\n"
md << "6. 控制器来源（Rails 集成，本次以等价的 `PaperTrail.request` 直接设置模拟）: " \
       "`lib/paper_trail/frameworks/rails/controller.rb:51` `info_for_paper_trail`、`:96` `set_paper_trail_controller_info`、`:86` `set_paper_trail_whodunnit`。\n"
md << "7. 回滚清理: `lib/paper_trail/record_trail.rb:18` `clear_rolled_back_versions` → `versions.reset`（仅清关联缓存；行由事务回滚撤销）。\n"
md << "8. Version 模型: `lib/paper_trail/frameworks/active_record/models/paper_trail/version.rb:13`（默认表名 `versions`）；" \
       "默认序列化器 YAML（`lib/paper_trail/config.rb:24`）；默认版本错误行为 `:legacy`（`lib/paper_trail/config.rb:33`，本次无版本写入错误）。\n\n"

md << "## 七、产物与独立复核\n\n"
md << "- 本报告: `audit/out/reconciliation.md`；机器可读: `audit/out/reconciliation.json`\n"
md << "- 层1 来源台账: `audit/out/source_ledger.json`\n"
md << "- 层2 边界 trace: `audit/out/persistence_trace.json`\n"
md << "- 层3 表直读: `audit/out/db_dump.json`\n"
md << "- SQLite 数据库: `audit/data/approval_attribution.sqlite3`\n"
md << "- 不经 Ruby 的 CLI 复核: `bash audit/recheck_sqlite_cli.sh`（使用 `/usr/bin/sqlite3 -json`）\n\n"
md << "## 八、归因口径（排查时的判定规则）\n\n"
md << "- **可确认责任方** 的最低证据: `versions.whodunnit` 非空，且其值与请求作用域来源（控制器/服务设置点）一致——" \
       "因为该列在库中只来自 `PaperTrail.request.whodunnit`。\n"
md << "- **元数据名称列（如 actor_label）只是额外数据**: 模型 meta 与 controller_info 可同名碰撞、可被后合并覆盖、" \
       "可回显业务表字段；它能证明“某个来源提供过这个字符串”，不能单独证明自然人操作者。\n"
md << "- **后台/作业上下文**: 若无请求作用域，`whodunnit` 为 NULL；需结合作业日志/调度台账确认执行上下文；" \
       "任务以何身份运行若资料不足，责任人标记为**不能确定**，不得用 meta 回显名替代。\n"
md << "- **回滚/失败事务**: 同事务内的版本插入会随回滚消失；表中无行即无版本证据，台账尝试不得当作已记录行为。\n"

File.write(File.join(OUT_DIR, "reconciliation.md"), md)
write_json(File.join(OUT_DIR, "reconciliation.json"), reconciliation)
write_json(File.join(OUT_DIR, "source_ledger.json"), LEDGER)

# 收尾: 断开 AR 连接，checkpoint WAL 并切回 delete 日志模式，
# 使交付的单个 approval_attribution.sqlite3 自包含（无 -wal/-shm 依赖）。
begin
  ActiveRecord::Base.connection_pool.disconnect!
  final_db = SQLite3::Database.new(DB_PATH)
  final_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
  final_db.execute("PRAGMA journal_mode=DELETE")
  final_db.close
rescue StandardError => e
  warn "数据库收尾警告（不影响核对结果）: #{e.class}: #{e.message}"
end

puts "\n== 产物 =="
puts "  #{File.join(OUT_DIR, "reconciliation.md")}"
puts "  #{File.join(OUT_DIR, "reconciliation.json")}"
puts "  #{File.join(OUT_DIR, "source_ledger.json")}"
puts "  #{File.join(OUT_DIR, "persistence_trace.json")}"
puts "  #{File.join(OUT_DIR, "db_dump.json")}"
puts "  #{DB_PATH}"
puts "\n核对结果: #{CHECKS.size - failed_checks.size}/#{CHECKS.size} 断言通过"
exit(failed_checks.empty? ? 0 : 1)
