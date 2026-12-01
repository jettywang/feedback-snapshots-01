# frozen_string_literal: true

# Read-only PaperTrail recovery planning toolkit.
#
# This library never updates business rows as part of planning or verification:
#   * PlanBuilder  reads current rows and PaperTrail versions, and reconstructs
#     historical field values with `Version#reify(dup: true)` (in-memory only).
#   * Gate         re-checks a saved plan against the live table and detects
#     drift (current record changed after the plan snapshot) and missing
#     material (approved fields absent from every PaperTrail capture).
#   * Applier      is the only component that writes, and only when presented
#     with an approval whose fingerprint matches the bound plan item AND a
#     fresh READY gate. The scenario runner exercises it only on a throwaway
#     local SQLite database.
#
# See .feedback/recovery/README.md for the review workflow.

require "json"
require "digest"
require "fileutils"
require "optparse"
require "time"

REPO_ROOT = File.expand_path("../..", __dir__)
LIB_PATH = File.join(REPO_ROOT, "lib")
$LOAD_PATH.unshift(LIB_PATH) unless $LOAD_PATH.include?(LIB_PATH)

require "active_record"
require "paper_trail"
require "paper_trail/frameworks/active_record"
require "paper_trail/serializers/json"

PaperTrail.config.serializer = PaperTrail::Serializers::JSON
PaperTrail.config.enabled = true

# The local fixture business table. In a real deployment this class would be
# the application's own versioned model; the planning logic below only relies
# on ActiveRecord + PaperTrail's public `reify`/`changeset` APIs.
class CaseRecord < ActiveRecord::Base
  self.table_name = "case_records"
  has_paper_trail
end

module Recovery
  PLAN_SCHEMA = "pt-recovery-plan/1"
  ITEM_TYPE = "CaseRecord"
  RECORD_TABLE = "case_records"

  module_function

  def utc_iso(value)
    return nil if value.nil?
    if value.respond_to?(:utc)
      value.utc.strftime("%Y-%m-%dT%H:%M:%S.%6NZ")
    else
      value.to_s
    end
  end

  # Make values JSON-serializable and comparable across AR/raw reads.
  def json_safe(value)
    case value
    when nil, String, Integer, Float, TrueClass, FalseClass
      value
    when Time, Date, DateTime
      utc_iso(value)
    when Hash
      value.each_with_object({}) { |(key, val), hash| hash[key.to_s] = json_safe(val) }
    when Array
      value.map { |val| json_safe(val) }
    else
      value.to_s
    end
  end

  def canonical_json(value)
    JSON.generate(json_safe(value), sort_keys: true)
  end

  def fingerprint(value)
    "sha256:#{Digest::SHA256.hexdigest(canonical_json(value))}"
  end

  def generator_info
    {
      "plan_schema" => PLAN_SCHEMA,
      "ruby" => RUBY_VERSION,
      "paper_trail" => PaperTrail.gem_version.to_s,
      "activerecord" => ActiveRecord.gem_version.to_s,
      "serializer" => PaperTrail.config.serializer.name
    }
  end

  def connect!(db_path)
    FileUtils.mkdir_p(File.dirname(db_path)) unless File.dirname(db_path) == "."
    ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: db_path)
  end

  def create_versions_table!
    connection = ActiveRecord::Base.connection
    return if connection.table_exists?("versions")

    connection.create_table(:versions) do |table|
      table.string :whodunnit
      table.datetime :created_at
      table.string :item_id, null: false
      table.string :item_type
      table.string :event, null: false
      table.text :object
      table.text :object_changes
    end
    connection.add_index :versions, %i[item_type item_id]
  end

  def create_case_records_table!(with_material_ref:)
    connection = ActiveRecord::Base.connection
    return if connection.table_exists?(RECORD_TABLE)

    connection.create_table(RECORD_TABLE) do |table|
      table.string :case_no, null: false
      table.string :title
      table.string :status
      table.string :severity
      table.string :owner
      table.text :summary
      table.string :material_ref if with_material_ref
      table.integer :lock_version, default: 0, null: false
      table.datetime :created_at
      table.datetime :updated_at
    end
    connection.add_index RECORD_TABLE, :case_no, unique: true
  end

  # Simulates a column added after historical versions were written (schema
  # evolution), which is one real-world cause of "missing material".
  def add_material_ref_column!
    connection = ActiveRecord::Base.connection
    connection.add_column(RECORD_TABLE, :material_ref, :string) unless connection.column_exists?(RECORD_TABLE, :material_ref)
    CaseRecord.reset_column_information
    connection.schema_cache.clear!
  end

  def raw_row(table, id)
    sql = "SELECT * FROM #{table} WHERE id = #{id.to_i} LIMIT 1"
    rows = ActiveRecord::Base.connection.exec_query(sql).to_a
    rows.first
  end

  def latest_version_id(item_type, item_id)
    PaperTrail::Version.where(item_type: item_type, item_id: item_id.to_s).maximum(:id)
  end

  # Stable current-state snapshot used as the plan baseline. The fingerprint
  # covers the raw stored row (so timestamp/type casting cannot drift) plus the
  # newest PaperTrail version id, which moves on every tracked change.
  def state_snapshot(record_id)
    row = raw_row(RECORD_TABLE, record_id)
    latest = latest_version_id(ITEM_TYPE, record_id)
    {
      "row" => json_safe(row),
      "latest_version_id" => latest,
      "fingerprint" => fingerprint("row" => row, "latest_version_id" => latest)
    }
  end
end

# Builds the read-only recovery plan for one approval request.
class Recovery::PlanBuilder
  def initialize(request)
    @request = request
  end

  def self.build(request)
    new(request).build
  end

  def build
    items = Array(@request["items"]).map { |item_request| build_item(item_request) }
    {
      "plan_schema" => Recovery::PLAN_SCHEMA,
      "request_id" => @request["request_id"],
      "reviewer" => @request["reviewer"],
      "purpose" => @request["purpose"],
      "generated_at" => Recovery.utc_iso(Time.now),
      "generator" => Recovery.generator_info,
      "policy" => {
        "mode" => "read-only",
        "planner_performs_writes" => false,
        "approved_field_whitelist" => "Only fields listed in an item's approved_fields may be restored.",
        "approval_binding" => "Approval must reference the item plan_fingerprint, which covers target version, field scope, baseline and proposed values.",
        "drift_rule" => "A current-record update after the plan snapshot changes the baseline fingerprint; affected approved fields must be re-reviewed and the plan regenerated.",
        "missing_material_rule" => "An approved field absent from the target snapshot and all sibling captures blocks the item until material is sourced or scope is narrowed."
      },
      "items" => items,
      "summary" => summarize(items)
    }
  end

  private

  def build_item(item_request)
    case_no = item_request["case_no"]
    approved = Array(item_request["approved_fields"]).map(&:to_s)
    requested = Array(item_request["requested_fields"] || approved).map(&:to_s)
    target_id = item_request["target_version_id"].to_i

    record = CaseRecord.find_by!(case_no: case_no)
    version = PaperTrail::Version.find(target_id)
    validate_link!(version, record)

    snapshot = version.object.nil? ? {} : (version.object_deserialized || {})
    reified = version.reify(dup: true)
    changeset = version.changeset || {}
    baseline = Recovery.state_snapshot(record.id)

    field_plans = approved.map do |field|
      build_field_plan(field, baseline["row"], version, snapshot, reified, changeset)
    end

    missing_materials = field_plans.reject { |field_plan| field_plan["recoverable"] }.map do |field_plan|
      {
        "field" => field_plan["field"],
        "reason_code" => field_plan["reason_code"],
        "reason" => field_plan["reason"],
        "target_version_id" => version.id,
        "snapshot_has_key" => field_plan["snapshot_has_key"],
        "sibling_captures" => sibling_captures(version, field_plan["field"])
      }
    end

    binding_payload = {
      "plan_schema" => Recovery::PLAN_SCHEMA,
      "request_id" => @request["request_id"],
      "item_key" => case_no,
      "item_type" => Recovery::ITEM_TYPE,
      "item_id" => record.id,
      "target_version_id" => version.id,
      "target_event" => version.event,
      "approved_fields" => approved.sort,
      "baseline_fingerprint" => baseline["fingerprint"],
      "proposed_values" => field_plans.each_with_object({}) do |field_plan, hash|
        hash[field_plan["field"]] = field_plan["historical_value"]
      end
    }

    item = {
      "item_key" => case_no,
      "request_id" => @request["request_id"],
      "item_type" => Recovery::ITEM_TYPE,
      "item_id" => record.id,
      "record_table" => Recovery::RECORD_TABLE,
      "requested_fields" => requested,
      "approved_fields" => approved,
      "target_version" => {
        "id" => version.id,
        "event" => version.event,
        "whodunnit" => version.whodunnit,
        "created_at" => Recovery.json_safe(version.created_at),
        "object_sha256" => Digest::SHA256.hexdigest(version.object.to_s),
        "object_changes_present" => !version.object_changes.nil?,
        "semantics" => "For an update version, `object` is the before-change image; Version#reify reconstructs that state without persisting."
      },
      "current_state_at_plan" => baseline,
      "proposed_changes" => field_plans,
      "missing_materials" => missing_materials,
      "binding_payload" => binding_payload,
      "plan_fingerprint" => Recovery.fingerprint(binding_payload)
    }
    item["gate_at_plan"] = Recovery::Gate.evaluate(item)
    item
  end

  def build_field_plan(field, current_row, version, snapshot, reified, changeset)
    snapshot_has_key = snapshot.is_a?(Hash) && snapshot.key?(field)
    historical_value = reified ? Recovery.json_safe(reified.read_attribute(field)) : nil

    pair = changeset[field] || changeset[field.to_sym]
    in_changeset = !pair.nil?
    before_value = in_changeset ? Recovery.json_safe(pair[0]) : nil
    after_value = in_changeset ? Recovery.json_safe(pair[1]) : nil

    cross_check, cross_detail = cross_validate(snapshot_has_key, in_changeset, historical_value, before_value)

    recoverable = snapshot_has_key && !reified.nil?
    reason_code = nil
    reason = nil
    unless recoverable
      if version.object.nil?
        reason_code = "TARGET_VERSION_HAS_NO_OBJECT"
        reason = "目标版本没有 object 快照（PaperTrail 的 create 版本不写 object），无法用 reify 恢复该字段。"
      elsif !snapshot_has_key
        reason_code = "FIELD_ABSENT_FROM_VERSION_SNAPSHOT"
        reason = "目标版本 object 快照不含该字段：该字段在版本写入时不存在、被 skip 排除或未纳入追踪；PaperTrail 没有其历史值。"
      else
        reason_code = "REIFY_UNAVAILABLE"
        reason = "目标版本存在快照但 reify 未能重建记录。"
      end
    end

    {
      "field" => field,
      "current_value" => Recovery.json_safe(current_row[field]),
      "historical_value" => historical_value,
      "recoverable" => recoverable,
      "snapshot_has_key" => snapshot_has_key,
      "source" => recoverable ? "paper_trail:versions.object via Version#reify(dup: true)" : nil,
      "target_changeset" => in_changeset ? { "before" => before_value, "after" => after_value } : nil,
      "cross_check" => cross_check,
      "cross_check_detail" => cross_detail,
      "reason_code" => reason_code,
      "reason" => reason
    }
  end

  def cross_validate(snapshot_has_key, in_changeset, historical_value, changeset_before)
    if snapshot_has_key && in_changeset
      if Recovery.canonical_json(historical_value) == Recovery.canonical_json(changeset_before)
        ["match_reify_equals_changeset_before", nil]
      else
        ["mismatch", { "reified_value" => historical_value, "changeset_before" => changeset_before }]
      end
    elsif snapshot_has_key
      ["snapshot_only_field_not_changed_by_target", nil]
    elsif in_changeset
      ["changeset_only_without_object_snapshot", nil]
    else
      ["no_change_record_for_field", nil]
    end
  end

  def sibling_captures(version, field)
    PaperTrail::Version
      .where(item_type: version.item_type, item_id: version.item_id)
      .order(:id)
      .map do |sibling|
        snapshot = sibling.object.nil? ? {} : (sibling.object_deserialized || {})
        changeset = begin
          sibling.changeset || {}
        rescue StandardError
          {}
        end
        in_object = snapshot.is_a?(Hash) && snapshot.key?(field)
        in_changes = changeset.is_a?(Hash) && (changeset.key?(field) || changeset.key?(field.to_sym))
        next unless in_object || in_changes

        {
          "version_id" => sibling.id,
          "event" => sibling.event,
          "object_has_key" => in_object,
          "changeset_has_key" => in_changes
        }
      end.compact
  end

  def validate_link!(version, record)
    return if version.item_type == Recovery::ITEM_TYPE && version.item_id.to_s == record.id.to_s

    raise ArgumentError,
          "target version #{version.id} links to #{version.item_type}##{version.item_id}, " \
          "not #{Recovery::ITEM_TYPE}##{record.id} (#{record.case_no})"
  end

  def summarize(items)
    items.each_with_object({ "READY" => [], "BLOCKED_DRIFT" => [], "BLOCKED_MISSING_MATERIAL" => [], "OTHER" => [] }) do |item, summary|
      verdict = item.dig("gate_at_plan", "verdict") || "OTHER"
      bucket = summary.key?(verdict) ? verdict : "OTHER"
      summary[bucket] << item["item_key"]
    end
  end
end

# Re-evaluates a plan item against the current database state. Pure reads.
class Recovery::Gate
  def self.evaluate(item)
    new(item).evaluate
  end

  def initialize(item)
    @item = item
  end

  def evaluate
    result = {
      "verdict" => nil,
      "evaluated_at" => Recovery.utc_iso(Time.now),
      "reasons" => [],
      "drift" => nil,
      "field_gates" => [],
      "missing_fields" => []
    }

    table = @item["record_table"] || Recovery::RECORD_TABLE
    record_id = @item["item_id"]
    row = begin
      Recovery.raw_row(table, record_id)
    rescue StandardError
      nil
    end

    if row.nil?
      result["verdict"] = "BLOCKED_RECORD_MISSING"
      result["reasons"] << "当前表 #{table} 中找不到 id=#{record_id}；记录可能已被删除，必须人工重审。"
      return result
    end

    baseline = @item["current_state_at_plan"] || {}
    baseline_row = baseline["row"] || {}
    baseline_latest = baseline["latest_version_id"]
    live_latest = Recovery.latest_version_id(@item["item_type"], record_id)
    live_fingerprint = Recovery.fingerprint("row" => row, "latest_version_id" => live_latest)
    baseline_match = live_fingerprint == baseline["fingerprint"]

    changed_columns = diff_rows(baseline_row, row)
    approved = Array(@item["approved_fields"]).map(&:to_s)
    approved_drift = changed_columns.select { |change| approved.include?(change["column"]) }

    result["drift"] = {
      "baseline_fingerprint" => baseline["fingerprint"],
      "live_fingerprint" => live_fingerprint,
      "baseline_match" => baseline_match,
      "baseline_latest_version_id" => baseline_latest,
      "live_latest_version_id" => live_latest,
      "latest_version_moved" => live_latest != baseline_latest,
      "changed_columns" => changed_columns,
      "approved_drift_fields" => approved_drift.map { |change| change["column"] }
    }

    target_meta = @item["target_version"] || {}
    target = PaperTrail::Version.find_by(id: target_meta["id"])
    if target.nil?
      result["verdict"] = "BLOCKED_TARGET_VERSION"
      result["reasons"] << "目标历史版本 #{target_meta["id"]} 已不存在（versions 表可能被清理）。"
      return result
    end

    expected_digest = target_meta["object_sha256"]
    if expected_digest && Digest::SHA256.hexdigest(target.object.to_s) != expected_digest
      result["verdict"] = "BLOCKED_TARGET_VERSION"
      result["reasons"] << "目标版本 #{target.id} 的 object 摘要与计划绑定值不一致，版本载荷可能被改动。"
      return result
    end

    snapshot = target.object.nil? ? {} : (target.object_deserialized || {})
    reified = begin
      target.reify(dup: true)
    rescue StandardError
      nil
    end

    planned_by_field = Array(@item["proposed_changes"]).each_with_object({}) do |field_plan, hash|
      hash[field_plan["field"]] = field_plan
    end

    result["field_gates"] = approved.map do |field|
      in_snapshot = snapshot.is_a?(Hash) && snapshot.key?(field)
      {
        "field" => field,
        "live_value" => Recovery.json_safe(row[field]),
        "planned_historical_value" => planned_by_field[field]&.dig("historical_value"),
        "recoverable_now" => in_snapshot && !reified.nil?,
        "drifted_since_plan" => approved_drift.any? { |change| change["column"] == field }
      }
    end
    result["missing_fields"] = result["field_gates"].reject { |gate_field| gate_field["recoverable_now"] }.map { |gate_field| gate_field["field"] }

    if result["missing_fields"].any?
      result["verdict"] = "BLOCKED_MISSING_MATERIAL"
      result["reasons"] << "批准字段 #{result["missing_fields"].join(", ")} 在目标版本中仍无可恢复快照（资料缺项）：需补入材料来源，或把这些字段移出本次批准范围后重新出计划。"
    elsif !baseline_match
      result["verdict"] = "BLOCKED_DRIFT"
      if approved_drift.any?
        details = approved_drift.map { |change| "#{change["column"]}: #{change["baseline_value"].inspect} → #{change["live_value"].inspect}" }.join("; ")
        result["reasons"] << "计划快照后当前记录的批准字段已变化（#{details}）。原批准绑定的差异与指纹失效，必须重审受影响变更并重新生成计划、重新批准。"
      else
        columns = changed_columns.map { |change| change["column"] }.join(", ")
        result["reasons"] << "计划快照后记录发生更新（非批准字段：#{columns}）；需重核基线与影响面后再执行。"
      end
    else
      result["verdict"] = "READY"
      result["reasons"] << "当前状态与计划基线指纹一致；全部批准字段均可由目标版本 reify 恢复且交叉校验通过；计划指纹仍有效，可进入批准后的执行阶段。"
    end

    result
  end

  private

  def diff_rows(baseline_row, live_row)
    (baseline_row.keys | live_row.keys).filter_map do |column|
      baseline_value = Recovery.json_safe(baseline_row[column])
      live_value = Recovery.json_safe(live_row[column])
      next if Recovery.canonical_json(baseline_value) == Recovery.canonical_json(live_value)

      { "column" => column, "baseline_value" => baseline_value, "live_value" => live_value }
    end
  end
end

# The only write path in the toolkit. Refuses unless a fresh gate is READY and
# the approval carries the exact plan fingerprint. Not invoked by planning.
class Recovery::Applier
  def self.apply(item:, approval:)
    new(item, approval).apply
  end

  def initialize(item, approval)
    @item = item
    @approval = approval || {}
  end

  def apply
    gate = Recovery::Gate.evaluate(@item)
    return blocked("gate", gate) unless gate["verdict"] == "READY"

    received = @approval["approved_plan_fingerprint"]
    unless received == @item["plan_fingerprint"]
      return {
        "applied" => false,
        "stage" => "approval_binding",
        "expected_plan_fingerprint" => @item["plan_fingerprint"],
        "received_plan_fingerprint" => received,
        "message" => "批准未绑定到当前计划指纹；审批必须引用本项 plan_fingerprint。"
      }
    end

    target = PaperTrail::Version.find(@item["target_version"]["id"])
    snapshot = target.object_deserialized || {}
    reified = target.reify(dup: true)
    record = CaseRecord.find(@item["item_id"])

    attributes = {}
    @item["approved_fields"].each do |field|
      unless snapshot.key?(field)
        return { "applied" => false, "stage" => "recoverability", "field" => field, "message" => "字段 #{field} 无可恢复快照。" }
      end
      attributes[field] = reified.read_attribute(field)
    end

    before_row = Recovery.raw_row(Recovery::RECORD_TABLE, record.id)
    approver = @approval["approver"] || "recovery-approver"
    PaperTrail.request(whodunnit: "recovery-apply:#{approver}") do
      record.update!(attributes)
    end
    record.reload
    after_row = Recovery.raw_row(Recovery::RECORD_TABLE, record.id)
    new_version = PaperTrail::Version.where(
      item_type: Recovery::ITEM_TYPE, item_id: record.id.to_s
    ).order(:id).last

    field_verification = @item["approved_fields"].map do |field|
      expected = Recovery.json_safe(attributes[field])
      actual = Recovery.json_safe(record.read_attribute(field))
      {
        "field" => field,
        "expected_value" => expected,
        "actual_value" => actual,
        "verified" => Recovery.canonical_json(expected) == Recovery.canonical_json(actual)
      }
    end

    {
      "applied" => true,
      "approver" => approver,
      "new_version_id" => new_version&.id,
      "new_version_whodunnit" => new_version&.whodunnit,
      "new_version_object_changes" => new_version&.changeset&.to_h,
      "before_row" => Recovery.json_safe(before_row),
      "after_row" => Recovery.json_safe(after_row),
      "field_verification" => field_verification,
      "all_fields_verified" => field_verification.all? { |entry| entry["verified"] }
    }
  end

  private

  def blocked(stage, gate)
    {
      "applied" => false,
      "stage" => stage,
      "verdict" => gate["verdict"],
      "reasons" => gate["reasons"],
      "message" => "闸门未通过（#{gate["verdict"]}），执行器拒绝写入。"
    }
  end
end

# Renders the human-reviewable recovery plan as Markdown. The same data is
# emitted as JSON by the scenario runner for machine checking.
module Recovery::Markdown
  module_function

  def document(plan:, final_gates: [], drill_results: [], checks: [])
    gates_by_key = final_gates.each_with_object({}) { |gate, hash| hash[gate["item_key"]] = gate }
    drill_by_key = drill_results.each_with_object({}) { |drill, hash| hash[drill["item_key"]] = drill }

    lines = []
    lines << "# PaperTrail 只读恢复计划（本地测试表验证）"
    lines << ""
    lines << "- 申请编号：`#{plan["request_id"]}`"
    lines << "- 审阅方：`#{plan["reviewer"]}`"
    lines << "- 目的：#{plan["purpose"]}"
    lines << "- 生成时间：#{plan["generated_at"]}"
    gen = plan["generator"]
    lines << "- 运行版本：Ruby #{gen["ruby"]} / PaperTrail #{gen["paper_trail"]} / ActiveRecord #{gen["activerecord"]} / serializer #{gen["serializer"]}"
    lines << "- 模式：**只读计划**。计划构建与闸门复核不写入业务表；`Version#reify(dup: true)` 仅在内存重建历史字段。"
    lines << ""
    lines << "## 批准如何绑定实际变化"
    lines << ""
    lines << "每个条目计算 `plan_fingerprint = sha256(canonical({目标版本, 批准字段集合, 基线指纹, 拟恢复值}))`。"
    lines << "批准必须引用该指纹；目标版本变化、字段范围变化、计划后当前记录更新或拟恢复值变化都会使指纹/闸门失效，必须重新出计划并重新批准。"
    lines << ""
    lines << "## 闸门规则"
    lines << ""
    lines << "- `READY`：当前行与计划基线指纹一致，全部批准字段在目标版本快照中可由 `reify` 恢复，可进入批准后的执行阶段。"
    lines << "- `BLOCKED_DRIFT`：计划快照后当前记录又有更新；报告列出发生变化的列与受影响的批准字段，须重审并重新生成计划。"
    lines << "- `BLOCKED_MISSING_MATERIAL`：批准字段在目标版本及全部同族版本中均无捕获（资料缺项）；须补材料或收窄批准字段。"
    lines << "- `BLOCKED_TARGET_VERSION` / `BLOCKED_RECORD_MISSING`：目标版本或当前记录缺失/摘要不一致，须人工处置。"
    lines << ""
    lines << "## 汇总结论"
    lines << ""
    lines << table(
      ["条目", "场景", "计划时闸门", "复核时闸门", "可否进入下一阶段"],
      plan["items"].map do |item|
        final_gate = gates_by_key[item["item_key"]]
        scenario = scenario_label(item["item_key"])
        next_stage = next_stage(item, final_gate)
        [
          "`#{item["item_key"]}`",
          scenario,
          verdict_badge(item.dig("gate_at_plan", "verdict")),
          final_gate ? verdict_badge(final_gate["verdict"]) : "—",
          next_stage
        ]
      end
    )
    lines << ""

    plan["items"].each do |item|
      lines.concat(render_item(item, gates_by_key[item["item_key"]], drill_by_key[item["item_key"]]))
    end

    lines << "## 本地执行器演练（仅测试库，证明闸门与批准绑定）"
    lines << ""
    if drill_results.empty?
      lines << "（未运行演练）"
    else
      lines << table(
        ["条目", "批准绑定", "执行前闸门", "结果", "证据"],
        drill_results.map do |drill|
          [
            "`#{drill["item_key"]}`",
            drill["approval"] ? "指纹匹配" : "指纹不符/未提供",
            verdict_badge(drill.dig("gate", "verdict") || drill["verdict"] || "—"),
            drill["applied"] ? "已执行（本地）" : "拒绝写入",
            drill["evidence"]
          ]
        end
      )
    end
    lines << ""

    lines << "## 自动化断言"
    lines << ""
    if checks.empty?
      lines << "（无）"
    else
      checks.each do |check|
        line = "- #{check["passed"] ? "✅" : "❌"} #{check["name"]}"
        line << " — #{check["detail"]}" unless check["passed"] || check["detail"].nil? || check["detail"].empty?
        lines << line
      end
      lines << ""
      lines << "> 每条断言的完整输入/输出证据保存在 `out/recovery-report.json` 的 `checks[].detail`。"
    end
    lines << ""

    lines << "## 可核对命令"
    lines << ""
    lines << "```sh"
    lines << "# 重新运行三场景（重建本地 SQLite 测试表并产出本计划与 JSON 报告）"
    lines << ".feedback/recovery/run_local_check.sh"
    lines << ""
    lines << "# 用保存的计划 JSON 对当前测试库重新做只读闸门复核"
    lines << "GEM_HOME=.feedback/vendor/ruby/4.0.0 ruby .feedback/recovery/recovery_plan.rb verify \\"
    lines << "  --db .feedback/recovery/out/recovery_test.sqlite3 \\"
    lines << "  --plan .feedback/recovery/out/recovery-plan.json"
    lines << ""
    lines << "# 单独使用 reify 查看某历史版本可重建的字段（不写库）"
    lines << "GEM_HOME=.feedback/vendor/ruby/4.0.0 ruby .feedback/recovery/recovery_plan.rb reify \\"
    lines << "  --db .feedback/recovery/out/recovery_test.sqlite3 --version-id <VERSION_ID>"
    lines << "```"
    lines << ""
    lines << "也可直接用 `sqlite3 .feedback/recovery/out/recovery_test.sqlite3 'SELECT id,item_type,item_id,event,whodunnit,object,object_changes FROM versions ORDER BY id;'` 核对原始版本载荷。"
    lines << ""

    lines.join("\n")
  end

  def render_item(item, final_gate, drill)
    out = []
    out << "## 条目 `#{item["item_key"]}`（#{scenario_label(item["item_key"])}）"
    out << ""
    out << "- 记录：`#{item["item_type"]}##{item["item_id"]}`（表 `#{item["record_table"]}`，业务键 `#{item["item_key"]}`）"
    tv = item["target_version"]
    out << "- 目标历史版本：`versions.id=#{tv["id"]}`，event=`#{tv["event"]}`，whodunnit=`#{tv["whodunnit"]}`，created_at=`#{tv["created_at"]}`"
    out << "- 目标版本 `object` SHA256：`#{tv["object_sha256"]}`"
    out << "- 计划指纹（批准绑定值）：`#{item["plan_fingerprint"]}`"
    out << ""

    baseline = item["current_state_at_plan"]
    out << "### 当前状态（计划快照 T0，只读读取）"
    out << ""
    row = baseline["row"] || {}
    out << table(["列", "当前值（T0）"], row.sort.map { |key, value| ["`#{key}`", format_value(value)] })
    out << ""
    out << "- 基线指纹：`#{baseline["fingerprint"]}`"
    out << "- 快照时最新版本 id：`#{baseline["latest_version_id"]}`"
    out << ""

    out << "### 批准字段与 PaperTrail 可恢复的实际变化（reify 预览）"
    out << ""
    out << table(
      ["批准字段", "当前值(T0)", "历史值(reify)", "可恢复", "证据 / 交叉校验"],
      item["proposed_changes"].map do |field_plan|
        evidence_parts = []
        if field_plan["recoverable"]
          evidence_parts << "来源：#{field_plan["source"]}"
        else
          evidence_parts << "不可恢复：#{field_plan["reason_code"]}"
        end
        if field_plan["target_changeset"]
          cs = field_plan["target_changeset"]
          evidence_parts << "changeset `[#{format_value(cs["before"])} → #{format_value(cs["after"])}]`"
        end
        evidence_parts << cross_label(field_plan["cross_check"])
        [
          "`#{field_plan["field"]}`",
          format_value(field_plan["current_value"]),
          format_value(field_plan["historical_value"]),
          field_plan["recoverable"] ? "是" : "**否**",
          evidence_parts.join("；")
        ]
      end
    )
    out << ""

    if item["missing_materials"].any?
      out << "### 缺失材料（阻断项）"
      out << ""
      item["missing_materials"].each do |missing|
        captures = missing["sibling_captures"]
        capture_text = if captures.empty?
                         "全部同族版本均未捕获该字段"
                       else
                         captures.map { |c| "v#{c["version_id"]}(#{c["event"]})" }.join(", ")
                       end
        out << "- 字段 `#{missing["field"]}`：#{missing["reason"]} 排查：#{capture_text}。"
      end
      out << ""
    else
      out << "### 缺失材料"
      out << ""
      out << "- 无：全部批准字段均在目标版本快照中找到历史值，并通过与 `object_changes` 的交叉校验。"
      out << ""
    end

    plan_gate = item.dig("gate_at_plan", "verdict")
    out << "### 闸门结论"
    out << ""
    out << "- 计划生成时：#{verdict_badge(plan_gate)} — #{item.dig("gate_at_plan", "reasons")&.join(" ")}"
    if final_gate
      out << "- 复核时：#{verdict_badge(final_gate["verdict"])} — #{final_gate["reasons"].join(" ")}"
      drift = final_gate["drift"]
      if drift && !drift["baseline_match"]
        out << "- 漂移列：#{drift["changed_columns"].map { |c| "`#{c["column"]}` #{format_value(c["baseline_value"])}→#{format_value(c["live_value"])}" }.join("；")}"
        out << "- 受影响的批准字段：#{drift["approved_drift_fields"].empty? ? "无" : drift["approved_drift_fields"].map { |f| "`#{f}`" }.join(", ")}"
      end
    end
    if drill
      out << "- 执行器演练：#{drill["applied"] ? "成功写入并逐字段校验通过（本地库）" : "被拒绝（#{drill["stage"]}/#{drill["verdict"]}）"}。"
    end
    out << ""
    out << "**处置建议**：#{recommendation(item["item_key"], plan_gate, final_gate)}"
    out << ""
    out << "---"
    out << ""
    out
  end

  def scenario_label(key)
    case key
    when "SEC-280-A" then "正常计划（基线未变）"
    when "SEC-280-B" then "当前记录计划后又更新（漂移）"
    when "SEC-280-C" then "资料缺项（历史未捕获字段）"
    else key
    end
  end

  def next_stage(item, final_gate)
    verdict = (final_gate || item["gate_at_plan"] || {})["verdict"]
    case verdict
    when "READY" then "✅ 可进入批准/执行（指纹绑定后）"
    when "BLOCKED_DRIFT" then "⛔ 暂缓：重新出计划并重审受影响字段"
    when "BLOCKED_MISSING_MATERIAL" then "⛔ 暂缓：补材料或收窄批准字段"
    else "⛔ 人工处置"
    end
  end

  def recommendation(key, plan_verdict, final_gate)
    verdict = (final_gate || { "verdict" => plan_verdict })["verdict"]
    case verdict
    when "READY"
      "批准人核对本指纹与字段差异后，可用 Applier 在执行阶段写入；执行前会再次跑闸门并校验批准指纹。"
    when "BLOCKED_DRIFT"
      "不要批准旧指纹。拉取计划后的新版本，针对发生变化的批准字段做合并/取舍，生成新 plan_fingerprint 后重新审批。"
    when "BLOCKED_MISSING_MATERIAL"
      "先从 PaperTrail 之外补齐 `material_ref` 等缺失材料的来源，或将批准范围收窄到可恢复字段（本演练已验证收窄后可 READY），再重新出计划。"
    else
      "按阻断原因人工核查版本表与当前记录。"
    end
  end

  def cross_label(check)
    case check
    when "match_reify_equals_changeset_before" then "reify 值与 changeset before 一致 ✅"
    when "mismatch" then "reify 与 changeset 不一致 ❌"
    when "snapshot_only_field_not_changed_by_target" then "目标版本未改该字段，取全量快照值"
    when "changeset_only_without_object_snapshot" then "仅 changeset 有记录"
    else "目标版本未记录该字段变更"
    end
  end

  def verdict_badge(verdict)
    label = {
      "READY" => "`READY`（可下一阶段）",
      "BLOCKED_DRIFT" => "`BLOCKED_DRIFT`（漂移，需重审）",
      "BLOCKED_MISSING_MATERIAL" => "`BLOCKED_MISSING_MATERIAL`（资料缺项）",
      "BLOCKED_TARGET_VERSION" => "`BLOCKED_TARGET_VERSION`",
      "BLOCKED_RECORD_MISSING" => "`BLOCKED_RECORD_MISSING`"
    }[verdict] || "`#{verdict}`"
    label
  end

  def format_value(value)
    return "NULL" if value.nil?
    text = value.to_s
    text.empty? ? '""' : text
  end

  def table(headers, rows)
    out = []
    out << "| #{headers.join(" | ")} |"
    out << "| #{headers.map { |_| "---" }.join(" | ")} |"
    rows.each do |row|
      escaped = row.map { |cell| cell.to_s.gsub("|", "\\|").gsub("\n", " ") }
      out << "| #{escaped.join(" | ")} |"
    end
    out.join("\n")
  end
end

# Command-line entry points used by reviewers and run_local_check.sh.
module Recovery::CLI
  module_function

  def run(argv)
    command = argv.shift
    case command
    when "reify"
      run_reify(argv)
    when "verify"
      run_verify(argv)
    when "-h", "--help", "help", nil
      puts usage
      command.nil? ? 1 : 0
    else
      warn "未知子命令: #{command}"
      puts usage
      1
    end
  end

  def run_reify(argv)
    options = {}
    parser = OptionParser.new do |opts|
      opts.banner = "用法: recovery_plan.rb reify --db DB_PATH --version-id ID"
      opts.on("--db PATH", "SQLite 测试库路径") { |value| options[:db] = value }
      opts.on("--version-id ID", "要单独 reify 的 versions.id") { |value| options[:version_id] = value.to_i }
    end
    parser.parse!(argv)
    raise OptionParser::MissingArgument, "--db is required" if options[:db].nil?
    raise OptionParser::MissingArgument, "--version-id is required" if options[:version_id].nil?

    Recovery.connect!(options[:db])
    version = PaperTrail::Version.find(options[:version_id])
    projection = version.reify(dup: true)
    payload = {
      "version" => {
        "id" => version.id,
        "item_type" => version.item_type,
        "item_id" => version.item_id,
        "event" => version.event,
        "whodunnit" => version.whodunnit,
        "created_at" => Recovery.json_safe(version.created_at)
      },
      "snapshot_keys" => version.object.nil? ? [] : version.object_deserialized.keys,
      "reified_attributes" => projection ? Recovery.json_safe(projection.attributes) : nil,
      "note" => "reify 只在内存重建历史记录，不执行任何写库操作。"
    }
    puts JSON.pretty_generate(payload)
    0
  rescue StandardError => error
    warn "reify 失败: #{error.class}: #{error.message}"
    1
  end

  def run_verify(argv)
    options = { strict: false }
    parser = OptionParser.new do |opts|
      opts.banner = "用法: recovery_plan.rb verify --db DB_PATH --plan PLAN_JSON [--strict]"
      opts.on("--db PATH", "SQLite 测试库路径") { |value| options[:db] = value }
      opts.on("--plan PATH", "PlanBuilder 产出的 recovery-plan.json") { |value| options[:plan] = value }
      opts.on("--strict", "任一条目非 READY 时以退出码 1 结束") { options[:strict] = true }
    end
    parser.parse!(argv)
    raise OptionParser::MissingArgument, "--db is required" if options[:db].nil?
    raise OptionParser::MissingArgument, "--plan is required" if options[:plan].nil?

    Recovery.connect!(options[:db])
    plan = JSON.parse(File.read(options[:plan]))
    gates = plan.fetch("items").map { |item| Recovery::Gate.evaluate(item) }
    puts JSON.pretty_generate({
      "plan_request_id" => plan["request_id"],
      "verified_at" => Recovery.utc_iso(Time.now),
      "gates" => gates.map { |gate| gate.slice("verdict", "reasons", "drift", "missing_fields", "field_gates") }
    })
    options[:strict] && gates.any? { |gate| gate["verdict"] != "READY" } ? 1 : 0
  rescue StandardError => error
    warn "verify 失败: #{error.class}: #{error.message}"
    1
  end

  def usage
    <<~USAGE
      Recovery plan toolkit (read-only planning; Applier writes only with a bound approval)

        ruby recovery_plan.rb reify  --db <sqlite> --version-id <id>
        ruby recovery_plan.rb verify --db <sqlite> --plan <recovery-plan.json> [--strict]

      The three-scenario end-to-end check is:
        .feedback/recovery/run_local_check.sh
    USAGE
  end
end

if __FILE__ == $PROGRAM_NAME
  exit Recovery::CLI.run(ARGV)
end
