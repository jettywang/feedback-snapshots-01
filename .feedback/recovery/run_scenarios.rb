#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end local validation of the PaperTrail read-only recovery plan.
#
# Builds a throwaway SQLite database with a `case_records` business table and
# the standard PaperTrail `versions` table, then exercises three controlled
# scenarios and asserts which items may proceed to the next stage:
#
#   SEC-280-A  normal plan          current record stays at the plan baseline -> READY
#   SEC-280-B  drifted current row  a new human update lands after the plan   -> BLOCKED_DRIFT
#   SEC-280-C  missing material     approved field never captured (schema   -> BLOCKED_MISSING_MATERIAL
#                                   evolution before the column existed)
#
# It then runs the guarded Applier as a local drill against the same test DB to
# prove the gate + approval fingerprint are enforced at write time. No external
# service or real data is touched.

require_relative "recovery_plan"

OUT_DIR = File.expand_path("out", __dir__)
DB_PATH = File.join(OUT_DIR, "recovery_test.sqlite3")
DRILL_DB_PATH = File.join(OUT_DIR, "recovery_apply_drill.sqlite3")
PLAN_JSON = File.join(OUT_DIR, "recovery-plan.json")
REPORT_JSON = File.join(OUT_DIR, "recovery-report.json")
PLAN_MD = File.join(OUT_DIR, "recovery-plan.md")

FileUtils.rm_f([DB_PATH, DRILL_DB_PATH])
FileUtils.mkdir_p(OUT_DIR)

Recovery.connect!(DB_PATH)
Recovery.create_versions_table!
# Phase 1 schema: `material_ref` does not exist yet (scenario C history).
Recovery.create_case_records_table!(with_material_ref: false)

$checks = []
checks = $checks

def check(name, condition, detail = nil)
  $checks << { "name" => name, "passed" => !!condition, "detail" => detail ? detail.to_s[0, 500] : nil }
  status = condition ? "PASS" : "FAIL"
  puts "  [#{status}] #{name}#{detail && !condition ? " — #{detail}" : ""}"
  condition
end

def with_actor(actor, &block)
  PaperTrail.request(whodunnit: actor, &block)
end

def create_case!(**options)
  actor = options.delete(:actor) || raise(ArgumentError, "actor keyword required")
  with_actor(actor) { CaseRecord.create!(options) }
end

def update_case!(record, attributes, actor:)
  with_actor(actor) { record.update!(attributes) }
  record.reload
  PaperTrail::Version.where(item_type: Recovery::ITEM_TYPE, item_id: record.id).order(:id).last
end

def row_for(case_no)
  record = CaseRecord.find_by!(case_no: case_no)
  [record, Recovery.raw_row(Recovery::RECORD_TABLE, record.id)]
end

puts "== 1. 构造场景 C：资料缺项（先于 material_ref 列存在的历史） =="
case_c = create_case!(
  case_no: "SEC-280-C",
  title: "导出接口存在未授权访问",
  status: "intake",
  severity: "high",
  owner: "wang",
  summary: "反馈-280：导出任务可越权读取其他租户材料。",
  actor: "analyst-wang"
)
update_case!(case_c, { status: "confirmed", severity: "critical" }, actor: "analyst-wang")
c_bad_version = update_case!(
  case_c,
  { status: "closed", severity: "low" },
  actor: "batch-svc-280"
)
c_target_id = c_bad_version.id
puts "  C target incident version id=#{c_target_id}（event=#{c_bad_version.event}）"

puts "== 2. 表结构演进：新增 material_ref 列（C 的旧版本不含该字段） =="
Recovery.add_material_ref_column!
check("ALTER TABLE 后模型识别 material_ref 列", CaseRecord.column_names.include?("material_ref"), CaseRecord.column_names.inspect)

puts "== 3. 构造场景 A：正常计划 =="
case_a = create_case!(
  case_no: "SEC-280-A",
  title: "登录页验证码可被绕过",
  status: "intake",
  severity: "medium",
  owner: "unassigned",
  summary: "反馈-280：验证码校验可通过重放绕过。",
  material_ref: "MAT-280-A1",
  actor: "analyst-lin"
)
update_case!(case_a, { status: "triage", owner: "lin" }, actor: "analyst-lin")
update_case!(
  case_a,
  { status: "confirmed", severity: "high", summary: "反馈-280：验证码校验可通过重放绕过；已复现。" },
  actor: "analyst-lin"
)
a_bad_version = update_case!(
  case_a,
  { status: "closed", severity: "low", owner: "unassigned" },
  actor: "batch-svc-280"
)
a_target_id = a_bad_version.id
puts "  A target incident version id=#{a_target_id}"

puts "== 4. 构造场景 B：计划时正常，计划后当前记录被再次更新 =="
case_b = create_case!(
  case_no: "SEC-280-B",
  title: "批量导出任务越权",
  status: "intake",
  severity: "medium",
  owner: "unassigned",
  summary: "反馈-280：批量导出可指定他人任务。",
  material_ref: "MAT-280-B1",
  actor: "analyst-chen"
)
update_case!(case_b, { status: "triage", owner: "chen" }, actor: "analyst-chen")
update_case!(case_b, { status: "confirmed", severity: "high" }, actor: "analyst-chen")
b_bad_version = update_case!(
  case_b,
  { status: "closed", severity: "low", owner: "unassigned" },
  actor: "batch-svc-280"
)
b_target_id = b_bad_version.id
puts "  B target incident version id=#{b_target_id}"

request = {
  "request_id" => "REV-280-READONLY-001",
  "reviewer" => "security-review",
  "purpose" => "安全审阅先核对 PaperTrail 可恢复的历史字段与精确差异，批准绑定计划指纹；本阶段不更新真实数据。",
  "items" => [
    { "case_no" => "SEC-280-A", "target_version_id" => a_target_id, "approved_fields" => %w[status severity owner] },
    { "case_no" => "SEC-280-B", "target_version_id" => b_target_id, "approved_fields" => %w[status severity owner] },
    { "case_no" => "SEC-280-C", "target_version_id" => c_target_id, "approved_fields" => %w[status severity material_ref] }
  ]
}

puts "== 5. 生成只读恢复计划（T0 基线，reify 预览，不写业务表） =="
plan = Recovery::PlanBuilder.build(request)
File.write(PLAN_JSON, JSON.pretty_generate(plan))
a_item = plan["items"].find { |item| item["item_key"] == "SEC-280-A" }
b_item = plan["items"].find { |item| item["item_key"] == "SEC-280-B" }
c_item = plan["items"].find { |item| item["item_key"] == "SEC-280-C" }

check("A 计划时闸门为 READY", a_item["gate_at_plan"]["verdict"] == "READY", a_item["gate_at_plan"]["reasons"])
check("B 计划时闸门为 READY（基线新鲜）", b_item["gate_at_plan"]["verdict"] == "READY", b_item["gate_at_plan"]["reasons"])
check("C 计划时因资料缺项 BLOCKED_MISSING_MATERIAL",
      c_item["gate_at_plan"]["verdict"] == "BLOCKED_MISSING_MATERIAL", c_item["gate_at_plan"]["reasons"])

a_item["proposed_changes"].each do |field_plan|
  check("A 字段 #{field_plan["field"]} 可恢复且 reify↔changeset 交叉一致",
        field_plan["recoverable"] && field_plan["cross_check"] == "match_reify_equals_changeset_before",
        field_plan)
end
%w[status severity].each do |field|
  fp = c_item["proposed_changes"].find { |entry| entry["field"] == field }
  check("C 可恢复字段 #{field} 交叉一致", fp["recoverable"] && fp["cross_check"] == "match_reify_equals_changeset_before", fp)
end
c_material = c_item["proposed_changes"].find { |entry| entry["field"] == "material_ref" }
check("C material_ref 标记为快照缺项",
      !c_material["recoverable"] && c_material["reason_code"] == "FIELD_ABSENT_FROM_VERSION_SNAPSHOT",
      c_material)
c_missing = c_item["missing_materials"].first
check("C 全同族版本均无 material_ref 捕获", c_missing && c_missing["sibling_captures"].empty?, c_missing)

plan["items"].each do |item|
  recomputed = Recovery.fingerprint(item["binding_payload"])
  check("条目 #{item["item_key"]} 的 plan_fingerprint 可由绑定载荷重算", recomputed == item["plan_fingerprint"],
        "stored=#{item["plan_fingerprint"]} recomputed=#{recomputed}")
end

puts "== 6. 模拟 B 的当前记录在计划之后被值班官再次更新（漂移） =="
case_b.reload
b_new_version = update_case!(
  case_b,
  {
    status: "reopened",
    owner: "chen",
    summary: "反馈-280：批量导出越权；值班官 chen 重新打开并补充处置记录（计划后变更）。"
  },
  actor: "duty-officer-chen"
)
b_drift_version_id = b_new_version.id
puts "  B post-plan version id=#{b_drift_version_id}"

puts "== 7. 对保存的计划做复核闸门（等价 verify CLI） =="
final_gates = plan["items"].map do |item|
  Recovery::Gate.evaluate(item).merge("item_key" => item["item_key"])
end
File.write(REPORT_JSON, JSON.pretty_generate(
  Recovery.json_safe({
    "run_at" => Recovery.utc_iso(Time.now),
    "database" => DB_PATH,
    "plan_file" => PLAN_JSON,
    "markdown_file" => PLAN_MD,
    "request" => request,
    "plan_summary_at_plan" => plan["summary"],
    "gates_at_gate" => final_gates,
    "checks" => checks
  })
))

gate_a = final_gates.find { |gate| gate["item_key"] == "SEC-280-A" }
gate_b = final_gates.find { |gate| gate["item_key"] == "SEC-280-B" }
gate_c = final_gates.find { |gate| gate["item_key"] == "SEC-280-C" }

check("A 复核仍为 READY（正常计划可进入下一阶段）", gate_a["verdict"] == "READY", gate_a["reasons"])
check("B 复核变为 BLOCKED_DRIFT", gate_b["verdict"] == "BLOCKED_DRIFT", gate_b["reasons"])
check("B 检测到最新版本移动", gate_b["drift"]["latest_version_moved"] == true)
check("B 受影响的批准字段为 status 与 owner",
      gate_b["drift"]["approved_drift_fields"].sort == %w[owner status],
      gate_b["drift"]["approved_drift_fields"])
check("B 漂移明细包含 status closed→reopened",
      gate_b["drift"]["changed_columns"].any? { |c| c["column"] == "status" && c["baseline_value"] == "closed" && c["live_value"] == "reopened" })
check("C 复核仍为 BLOCKED_MISSING_MATERIAL", gate_c["verdict"] == "BLOCKED_MISSING_MATERIAL", gate_c["reasons"])
check("C 缺失字段明确为 material_ref", gate_c["missing_fields"] == ["material_ref"], gate_c["missing_fields"])

reloaded_plan = JSON.parse(File.read(PLAN_JSON))
reloaded_verdicts = reloaded_plan["items"].map { |item| Recovery::Gate.evaluate(item)["verdict"] }
check("从磁盘重载 recovery-plan.json 后复核结论一致",
      reloaded_verdicts == ["READY", "BLOCKED_DRIFT", "BLOCKED_MISSING_MATERIAL"],
      reloaded_verdicts)

puts "== 8. 本地执行器演练：批准绑定 + 闸门强制（在主库的副本上写入） =="
# Keep the canonical gate-moment database (post B-drift, pre any restore write)
# at DB_PATH so the CLI verify/reify commands below reproduce the triad.
ActiveRecord::Base.connection.execute("PRAGMA wal_checkpoint(FULL)") rescue nil
FileUtils.cp(DB_PATH, DRILL_DB_PATH)
Recovery.connect!(DRILL_DB_PATH)
puts "  演练库副本：#{DRILL_DB_PATH}"
drill_views = []

# 8a. Tampered approval fingerprint must be rejected before any write.
tampered = Recovery::Applier.apply(
  item: a_item,
  approval: { "approved_plan_fingerprint" => "sha256:tampered", "approver" => "drill-tamper" }
)
a_latest_after_tamper = Recovery.latest_version_id(Recovery::ITEM_TYPE, case_a.id)
check("A 错误批准指纹被 approval_binding 层拒绝",
      tampered["applied"] == false && tampered["stage"] == "approval_binding", tampered)
check("A 被拒后没有产生新版本（仍为事故版本 #{a_target_id}）",
      a_latest_after_tamper == a_target_id, "latest=#{a_latest_after_tamper}")
drill_views << {
  "item_key" => "SEC-280-A（伪造批准）", "approval" => false, "applied" => false,
  "verdict" => "APPROVAL_BINDING_REJECTED",
  "evidence" => "执行器在写入前比对 plan_fingerprint 失败；latest_version_id 保持 #{a_target_id}"
}

# 8b. Valid bound approval for A -> guarded restore succeeds.
approval_a = { "approved_plan_fingerprint" => a_item["plan_fingerprint"], "approver" => "security-review@local-drill" }
res_a = Recovery::Applier.apply(item: a_item, approval: approval_a)
check("A 持匹配指纹的批准执行成功", res_a["applied"] == true, res_a["message"] || res_a)
check("A 三个批准字段写入后逐字段校验通过", res_a["all_fields_verified"] == true, res_a["field_verification"])
_, a_row_after = row_for("SEC-280-A")
check("A 当前行恢复为事故前好状态 confirmed/high/lin",
      a_row_after["status"] == "confirmed" && a_row_after["severity"] == "high" && a_row_after["owner"] == "lin",
      a_row_after)
check("A 未批准字段 material_ref 未被触碰", a_row_after["material_ref"] == "MAT-280-A1", a_row_after["material_ref"])
a_apply_changes = Recovery.json_safe(res_a["new_version_object_changes"])
check("A 恢复新版本的差异与计划批准差异逐对一致",
      a_apply_changes["status"] == %w[closed confirmed] &&
        a_apply_changes["severity"] == %w[low high] &&
        a_apply_changes["owner"] == %w[unassigned lin],
      a_apply_changes)
check("A 恢复版本 whodunnit 记录批准人",
      res_a["new_version_whodunnit"] == "recovery-apply:security-review@local-drill",
      res_a["new_version_whodunnit"])
drill_views << {
  "item_key" => "SEC-280-A", "approval" => true, "applied" => true, "verdict" => "READY",
  "evidence" => "写入 v#{res_a["new_version_id"]}（whodunnit=#{res_a["new_version_whodunnit"]}）；" \
                + res_a["field_verification"].map { |v| "#{v["field"]}=#{v["actual_value"]}#{v["verified"] ? "✓" : "✗"}" }.join("，")
}

# 8c. B must be refused by the drift gate even with a matching fingerprint.
approval_b = { "approved_plan_fingerprint" => b_item["plan_fingerprint"], "approver" => "security-review@local-drill" }
res_b = Recovery::Applier.apply(item: b_item, approval: approval_b)
b_latest_after = Recovery.latest_version_id(Recovery::ITEM_TYPE, case_b.id)
check("B 漂移闸门拒绝写入（即使指纹匹配）",
      res_b["applied"] == false && res_b["verdict"] == "BLOCKED_DRIFT", res_b)
check("B 拒绝后最新版本仍是计划后的值班官版本 #{b_drift_version_id}",
      b_latest_after == b_drift_version_id, "latest=#{b_latest_after}")
drill_views << {
  "item_key" => "SEC-280-B", "approval" => true, "applied" => false, "verdict" => "BLOCKED_DRIFT",
  "evidence" => "Gate 拒绝：#{gate_b["drift"]["approved_drift_fields"].join(",")} 已漂移；latest 仍为 v#{b_drift_version_id}"
}

# 8d. C as requested (includes material_ref) must be refused.
approval_c = { "approved_plan_fingerprint" => c_item["plan_fingerprint"], "approver" => "security-review@local-drill" }
res_c = Recovery::Applier.apply(item: c_item, approval: approval_c)
c_latest_after = Recovery.latest_version_id(Recovery::ITEM_TYPE, case_c.id)
check("C 缺项闸门拒绝整项写入",
      res_c["applied"] == false && res_c["verdict"] == "BLOCKED_MISSING_MATERIAL", res_c)
check("C 拒绝后最新版本仍是事故版本 #{c_target_id}", c_latest_after == c_target_id, "latest=#{c_latest_after}")
drill_views << {
  "item_key" => "SEC-280-C（原批准范围）", "approval" => true, "applied" => false,
  "verdict" => "BLOCKED_MISSING_MATERIAL",
  "evidence" => "material_ref 无历史捕获；latest 仍为 v#{c_target_id}"
}

# 8e. Narrowed C scope (only recoverable fields) produces a READY plan and apply.
narrow_request = {
  "request_id" => "#{request["request_id"]}-NARROW-C",
  "reviewer" => request["reviewer"],
  "purpose" => "把 C 的批准范围收窄到 PaperTrail 可证实的字段；material_ref 转外部材料流程。",
  "items" => [
    { "case_no" => "SEC-280-C", "target_version_id" => c_target_id, "approved_fields" => %w[status severity] }
  ]
}
narrow_plan = Recovery::PlanBuilder.build(narrow_request)
c_narrow_item = narrow_plan["items"].first
check("C 收窄到可恢复字段后计划闸门 READY",
      c_narrow_item["gate_at_plan"]["verdict"] == "READY", c_narrow_item["gate_at_plan"]["reasons"])
res_cn = Recovery::Applier.apply(
  item: c_narrow_item,
  approval: { "approved_plan_fingerprint" => c_narrow_item["plan_fingerprint"], "approver" => "security-review@local-drill" }
)
check("C 收窄范围执行成功且校验通过", res_cn["applied"] == true && res_cn["all_fields_verified"] == true, res_cn)
_, c_row_after = row_for("SEC-280-C")
check("C 收窄恢复后 status=confirmed、severity=critical",
      c_row_after["status"] == "confirmed" && c_row_after["severity"] == "critical", c_row_after)
drill_views << {
  "item_key" => "SEC-280-C（收窄字段）", "approval" => true, "applied" => true, "verdict" => "READY",
  "evidence" => "仅恢复 status/severity（v#{res_cn["new_version_id"]}）；material_ref 仍待外部材料补齐，未写入"
}

markdown = Recovery::Markdown.document(
  plan: plan,
  final_gates: final_gates,
  drill_results: drill_views,
  checks: checks
)
File.write(PLAN_MD, markdown)

report = JSON.parse(File.read(REPORT_JSON))
report["checks"] = checks
report["apply_drill_database"] = DRILL_DB_PATH
report["apply_drill"] = Recovery.json_safe(drill_views)
report["all_checks_passed"] = checks.all? { |check_entry| check_entry["passed"] }
File.write(REPORT_JSON, JSON.pretty_generate(Recovery.json_safe(report)))

puts ""
puts "== 结果汇总 =="
puts format("%-12s %-28s %-26s %s", "条目", "场景", "复核闸门", "下一阶段")
[
  ["SEC-280-A", "正常计划", gate_a["verdict"], "可进入（已演练绑定执行）"],
  ["SEC-280-B", "计划后当前记录变化", gate_b["verdict"], "阻断：重新出计划+重审"],
  ["SEC-280-C", "资料缺项", gate_c["verdict"], "阻断：补材料或收窄字段"]
].each { |row| puts format("%-12s %-28s %-26s %s", *row) }
puts ""
puts "检查项：#{checks.count { |c| c["passed"] }}/#{checks.size} 通过"
puts "产物："
puts "  #{PLAN_MD}"
puts "  #{PLAN_JSON}"
puts "  #{REPORT_JSON}"
puts "  #{DB_PATH}（闸门判定时刻的主测试库）"
puts "  #{DRILL_DB_PATH}（执行器演练写入的副本库）"

exit(checks.all? { |check_entry| check_entry["passed"] } ? 0 : 1)
