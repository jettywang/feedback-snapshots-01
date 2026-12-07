#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end acceptance scenario for FB-20261208-WORK-58614
# ("隐私导出策略升级保留历史可核查状态").
#
# Choreography (all artifacts are written under ./output):
#   1. Old policy privacy-phone/v1 is active (approval APR-PRIV-2026-0115-OLD).
#   2. Write A starts under v1 and receives its first batch, then is paused
#      before finalize — SmarterCSV buffers the rows and no public file exists.
#   3. The registry switches to privacy-phone/v2 (approval APR-PRIV-2026-1120-NEW).
#   4. Write B starts AFTER the switch and is pinned to v2.
#   5. The second batches are fed interleaved (A is still fed after the switch
#      and must keep using v1), then B and A are completed out of start order.
#   6. Read back both files with SmarterCSV and verify identity + bound rule.
#      The sample SAME-01 (service number 10086) renders identical text under
#      both policies; file identity (SHA-256) and the bound policy/approval
#      still distinguish the original basis.
#   7. Rollback to v1 under rollback approval APR-PRIV-2026-1208-RB01; write C
#      proves the rollback reproduces the old rule with a new approval chain.
#   8. Simulate a mid-delivery write failure for write D. The failed receipt
#      must carry approval: null / attestation invalid; no public CSV is
#      published and the partial bytes are quarantined.
#
# Run: ruby examples/policy_export_scenario/run_scenario.rb
# Exit status is 0 only if every acceptance check passes.

require "fileutils"
require "json"
require "time"

HERE = __dir__
LIB_DIR = File.expand_path("../../lib", HERE)
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)

require "smarter_csv"
require "smarter_csv/policy_export"

PE = SmarterCSV::PolicyExport

OUTPUT_ROOT = File.join(HERE, "output")
FileUtils.rm_rf(OUTPUT_ROOT)
FileUtils.mkdir_p(OUTPUT_ROOT)

# ---------------------------------------------------------------------------
# Domain setup: one shared column `phone`, identical header in every file.
# ---------------------------------------------------------------------------
FIELD = "phone"

SOURCE_ROWS = [
  { "id" => "M-001", "phone" => "13800138000" },
  { "id" => "M-002", "phone" => "13912345678" },
  { "id" => "SAME-01", "phone" => "10086" }, # short service hotline: unchanged by both rules
  { "id" => "M-003", "phone" => "18600001234" }
].freeze
SOURCES_BY_ID = SOURCE_ROWS.each_with_object({}) { |row, hash| hash[row["id"]] = row }
BATCH_ONE = [SOURCE_ROWS[0], SOURCE_ROWS[2]]   # M-001 + the coincident sample
BATCH_TWO = [SOURCE_ROWS[1], SOURCE_ROWS[3]]   # M-002 + M-003

MOBILE_PATTERN = /\A1[3-9]\d{9}\z/

# Old rule (v1): keep first 3 and last 4 digits of an 11-digit mobile, mask 4.
v1_transform = lambda do |value|
  text = value.to_s
  MOBILE_PATTERN.match?(text) ? "#{text[0, 3]}****#{text[-4, 4]}" : text
end

# New rule (v2): stronger masking — keep first 3 and last 2, mask 6.
v2_transform = lambda do |value|
  text = value.to_s
  MOBILE_PATTERN.match?(text) ? "#{text[0, 3]}******#{text[-2, 2]}" : text
end

approval_old = PE::Approval.new(
  approval_id: "APR-PRIV-2026-0115-OLD",
  approver: "林岚（隐私合规官）",
  approved_at: "2026-01-15T10:00:00+08:00",
  role: "policy_publication",
  scope: "共享导出列 phone：旧脱敏规则 privacy-phone/v1（保留前3后4）"
)
approval_new = PE::Approval.new(
  approval_id: "APR-PRIV-2026-1120-NEW",
  approver: "陈思远（数据安全负责人）",
  approved_at: "2026-11-20T16:40:00+08:00",
  role: "policy_publication",
  scope: "共享导出列 phone：新增强脱敏规则 privacy-phone/v2（保留前3后2）"
)
approval_rollback = PE::Approval.new(
  approval_id: "APR-PRIV-2026-1208-RB01",
  approver: "隐私合规委员会（应急回退）",
  approved_at: "2026-12-08T09:30:00+08:00",
  role: "rollback_authorization",
  scope: "新政策切换后导出异常，应急回退 phone 列至 privacy-phone/v1",
  reactivates: "APR-PRIV-2026-0115-OLD"
)

policy_v1 = PE::PolicyVersion.new(
  version: "privacy-phone/v1",
  field: FIELD,
  rule_id: "phone-mask-head3-tail4",
  transform: v1_transform,
  spec: {
    rule_family: "mobile_mask",
    mobile_pattern: '\A1[3-9]\d{9}\z',
    keep_head: 3,
    keep_tail: 4,
    mask_char: "*",
    mask_count: 4,
    non_matching_values: "passthrough"
  },
  approval: approval_old,
  description: "旧政策：11 位手机号保留前 3 位与后 4 位，中间 4 位掩码；非手机号（如 10086）原样输出。"
)
policy_v2 = PE::PolicyVersion.new(
  version: "privacy-phone/v2",
  field: FIELD,
  rule_id: "phone-mask-head3-tail2",
  transform: v2_transform,
  spec: {
    rule_family: "mobile_mask",
    mobile_pattern: '\A1[3-9]\d{9}\z',
    keep_head: 3,
    keep_tail: 2,
    mask_char: "*",
    mask_count: 6,
    non_matching_values: "passthrough"
  },
  approval: approval_new,
  description: "新政策：11 位手机号保留前 3 位与后 2 位，中间 6 位掩码；非手机号原样输出。"
)

registry = PE::Registry.new([policy_v1, policy_v2])
EXPORTER = PE::Exporter.new(OUTPUT_ROOT, registry: registry)
exporter = EXPORTER
VERIFIER = PE::ReadbackVerifier.new(OUTPUT_ROOT, registry: registry)
verifier = VERIFIER

CHECKS = []

def check(name, passed, detail = nil)
  CHECKS << { "name" => name, "passed" => passed == true, "detail" => detail.to_s }
  marker = passed ? "PASS" : "FAIL"
  puts "  [#{marker}] #{name}#{detail ? " — #{detail}" : ""}"
end

def section(title)
  puts
  puts "-" * 78
  puts title
  puts "-" * 78
end

def phase(event_name, **details)
  record = EXPORTER.audit.append("event" => "scenario_phase", "phase" => event_name, **details)
  puts "  >> #{event_name}#{details.empty? ? "" : " #{JSON.generate(details)}"}"
  record
end

def print_csv_file(path)
  puts File.read(path).lines.map { |line| "      | #{line.chomp}" }.join("\n")
end

def write_markdown_report(manifest, readback_report, cross_file, checks)
  lines = []
  lines << "# 策略切换场景证据报告（FB-20261208-WORK-58614）"
  lines << ""
  lines << "- 生成时间：#{manifest["generated_at"]}"
  lines << "- 机制：`SmarterCSV::PolicyExport` 为每次 `SmarterCSV::Writer` 写入在启动时快照政策版本与批准；转换经 `value_converters` 在写入时固定，切换/回退不影响在途 writer。"
  lines << ""
  lines << "## 交付物与绑定"
  lines << ""
  lines << "| 文件 | 状态 | 政策版本 | 政策摘要前 12 位 | 批准 | SHA-256 前 16 位 |"
  lines << "| --- | --- | --- | --- | --- | --- |"
  manifest["artifacts"].each do |artifact|
    lines << "| `#{artifact["csv"]}` | #{artifact["role"]} | #{artifact["policy_version"] || artifact["attempted_policy_version"]} | #{(artifact["policy_digest"] || "").to_s[0, 12]} | #{artifact["approval_id"] || artifact["attempted_approval_id"] || "—"} | #{(artifact["sha256"] || "").to_s[0, 16]} |"
  end
  lines << ""
  lines << "## 同文本样本与身份区分"
  lines << ""
  lines << "- A（v1）与 B（v2）中 `SAME-01` 的 `phone` 读回均为 `10086`（短号不在手机号掩码规则内）。"
  lines << "- 但两份成品 SHA-256 不同（A `#{cross_file["files_distinct_identity"]["old_sha256"][0, 16]}` / B `#{cross_file["files_distinct_identity"]["new_sha256"][0, 16]}`），绑定政策摘要与批准均不同。"
  lines << "- 区分行：`M-001` 在 A 为 `138****8000`（仅匹配 v1），在 B 为 `138******00`（仅匹配 v2）。"
  lines << ""
  lines << "## 读回核对"
  lines << ""
  %w[old_v1_A new_v2_B rollback_v1_C].each do |key|
    evidence = readback_report["files"][key]
    lines << "### #{key}"
    lines << ""
    lines << "- 身份一致：#{evidence["identity_match"]}；全部行符合绑定规则：#{evidence["all_rows_match_bound_policy"]}；批准 attestation：#{evidence["approval_attestation_valid"]}"
    lines << ""
    lines << "| id | 读回 phone | 绑定政策期望 | 符合绑定 |"
    lines << "| --- | --- | --- | --- |"
    evidence["row_checks"].each do |check|
      lines << "| #{check["id"]} | `#{check["observed"]}` | `#{check["bound_expected"]}` | #{check["matches_bound_policy"]} |"
    end
    lines << ""
  end
  lines << "## 失败回执"
  lines << ""
  failed = readback_report["failed_D"]["receipt"]
  lines << "- 状态：`#{failed["status"]}`；`approval`：`#{failed["approval"].inspect}`；attestation valid：`#{failed["approval_attestation"]["valid"]}`"
  lines << "- 错误：`#{failed["error"]["class"]}: #{failed["error"]["message"]}`"
  lines << "- 隔离部分文件：`#{failed["partial_artifact"]["path"]}`（#{failed["partial_artifact"]["byte_size"]} bytes），公开路径 `csv/contacts_failed_delivery.csv` 不存在。"
  lines << ""
  lines << "## 检查项（#{checks.count { |c| c["passed"] }}/#{checks.size} 通过）"
  lines << ""
  checks.each { |check| lines << "- #{check["passed"] ? "✅" : "❌"} #{check["name"]}#{check["detail"].empty? ? "" : " — `#{check["detail"]}`"}" }
  lines << ""
  File.open(File.join(OUTPUT_ROOT, "evidence", "scenario_report.md"), "w:UTF-8") do |file|
    file.write(lines.join("\n"))
  end
end

begin
  # -------------------------------------------------------------------------
  # Phase 0: old policy is the active approved rule.
  # -------------------------------------------------------------------------
  section("Phase 0 — 旧政策 privacy-phone/v1 在效（批准 APR-PRIV-2026-0115-OLD）")
  registry.activate!(
    "privacy-phone/v1",
    authorization: approval_old,
    reason: "基线：共享 CSV phone 列按旧脱敏政策导出"
  )
  phase("activate_old_policy", registry_current: registry.current_version)
  check("初始当前政策为 v1", registry.current_version == "privacy-phone/v1")

  # -------------------------------------------------------------------------
  # Phase 1: write A starts under the old rule and is paused before delivery.
  # -------------------------------------------------------------------------
  section("Phase 1 — 旧规则写入 A 启动，写入第一批后停在完成之前")
  job_old = exporter.start("contacts_old_policy_v1.csv", writer_id: "w-scenario-01-old-A")
  job_old << BATCH_ONE

  phase("old_writer_a_buffered_before_finalize",
        writer_id: job_old.writer_id, pinned_policy: job_old.policy.version,
        registry_current: registry.current_version)

  check("A 在启动时绑定 v1", job_old.policy.version == "privacy-phone/v1")
  check("A 的绑定批准是旧批准", job_old.binding.authorization&.dig("approval_id") == "APR-PRIV-2026-0115-OLD")
  check("A 完成前公开 CSV 路径不存在", !File.exist?(exporter.published_path("contacts_old_policy_v1.csv")))
  check("A 的暂存文件在 SmarterCSV 缓冲阶段仍为空",
        File.exist?(job_old.staging_path) && File.size(job_old.staging_path) == 0,
        "staging=#{File.size(job_old.staging_path)} bytes（行在 SmarterCSV 临时缓冲中）")

  # -------------------------------------------------------------------------
  # Phase 2: policy switch while A is still open / unfinished.
  # -------------------------------------------------------------------------
  section("Phase 2 — 切换政策到 privacy-phone/v2（批准 APR-PRIV-2026-1120-NEW）")
  registry.switch!(
    "privacy-phone/v2",
    authorization: approval_new,
    reason: "隐私导出升级：phone 列启用更强脱敏"
  )
  phase("switch_to_new_policy", registry_current: registry.current_version)
  check("切换后全局当前政策为 v2", registry.current_version == "privacy-phone/v2")
  check("已启动的 A 仍固定在 v1（不混用规则）", job_old.policy.version == "privacy-phone/v1")
  check("A 的固定转换仍产出旧格式",
        job_old.policy.convert("13912345678") == "139****5678",
        job_old.policy.convert("13912345678"))

  # -------------------------------------------------------------------------
  # Phase 3: write B starts after the switch, pinned to the new rule.
  # -------------------------------------------------------------------------
  section("Phase 3 — 切换后启动第二份写入 B，绑定 v2")
  job_new = exporter.start("contacts_new_policy_v2.csv", writer_id: "w-scenario-02-new-B")
  job_new << BATCH_ONE

  phase("new_writer_b_started_after_switch",
        writer_id: job_new.writer_id, pinned_policy: job_new.policy.version,
        registry_current: registry.current_version)

  check("B 在切换后启动并绑定 v2", job_new.policy.version == "privacy-phone/v2")
  check("B 的绑定批准是新批准", job_new.binding.authorization&.dig("approval_id") == "APR-PRIV-2026-1120-NEW")
  check("B 的固定转换产出新格式",
        job_new.policy.convert("13912345678") == "139******78",
        job_new.policy.convert("13912345678"))

  # -------------------------------------------------------------------------
  # Phase 4: interleave the remaining batches — A is fed AFTER the switch.
  # -------------------------------------------------------------------------
  section("Phase 4 — 交错喂入第二批：切换后继续给 A 写行，再给 B 写行")
  job_old << BATCH_TWO
  phase("old_writer_a_second_batch_after_switch",
        pinned_policy: job_old.policy.version, registry_current: registry.current_version,
        row_count: job_old.row_count)
  check("切换后追加给 A 的行仍由 v1 转换（转换时点在写入时固定）",
        job_old.policy.convert("18600001234") == "186****1234")

  job_new << BATCH_TWO
  phase("new_writer_b_second_batch", row_count: job_new.row_count)
  check("B 的第二批由 v2 转换", job_new.policy.convert("18600001234") == "186******34")

  # -------------------------------------------------------------------------
  # Phase 5: interleave completion — B finishes first although A started first.
  # -------------------------------------------------------------------------
  section("Phase 5 — 交错完成两份写入（先交付 B，再交付 A）")
  receipt_new = job_new.finish!
  phase("new_file_b_delivered", file: receipt_new.file_name, sha256: receipt_new.sha256)
  check("B 回执状态 delivered", receipt_new.delivered?, receipt_new.status)

  receipt_old = job_old.finish!
  phase("old_file_a_delivered", file: receipt_old.file_name, sha256: receipt_old.sha256)
  check("A 回执状态 delivered", receipt_old.delivered?, receipt_old.status)

  puts "\n  A 成品 csv/contacts_old_policy_v1.csv（v1 旧规则）:"
  print_csv_file(exporter.published_path("contacts_old_policy_v1.csv"))
  puts "  B 成品 csv/contacts_new_policy_v2.csv（v2 新规则）:"
  print_csv_file(exporter.published_path("contacts_new_policy_v2.csv"))

  check("两份公开 CSV 均已落盘",
        File.file?(exporter.published_path("contacts_old_policy_v1.csv")) &&
          File.file?(exporter.published_path("contacts_new_policy_v2.csv")))
  check("A/B 的文件身份（SHA-256）不同", receipt_old.sha256 != receipt_new.sha256)
  check("A/B 绑定的政策版本不同",
        receipt_old.policy_version == "privacy-phone/v1" &&
          receipt_new.policy_version == "privacy-phone/v2")
  check("A/B 绑定的政策摘要不同",
        receipt_old.data.dig("policy", "policy_digest") != receipt_new.data.dig("policy", "policy_digest"))
  check("A/B 绑定的批准不同",
        receipt_old.approval&.dig("approval_id") == "APR-PRIV-2026-0115-OLD" &&
          receipt_new.approval&.dig("approval_id") == "APR-PRIV-2026-1120-NEW")
  check("两份回执都带有效批准 attestation",
        receipt_old.approval_valid? && receipt_new.approval_valid?)

  # -------------------------------------------------------------------------
  # Phase 6: read back with SmarterCSV and verify identity + adopted rule.
  # -------------------------------------------------------------------------
  section("Phase 6 — SmarterCSV 读回：文件身份 + 实际采用规则双重核对")
  verifier = PE::ReadbackVerifier.new(OUTPUT_ROOT, registry: registry)
  evidence_old = verifier.verify(receipt_old, sources_by_id: SOURCES_BY_ID)
  evidence_new = verifier.verify(receipt_new, sources_by_id: SOURCES_BY_ID)

  check("A 读回 SHA-256 与回执身份一致", evidence_old["identity_match"])
  check("B 读回 SHA-256 与回执身份一致", evidence_new["identity_match"])
  check("A 全部读回单元格符合其绑定的 v1 规则", evidence_old["all_rows_match_bound_policy"],
        evidence_old["row_checks"].map { |c| "#{c["id"]}=#{c["observed"]}" }.join(", "))
  check("B 全部读回单元格符合其绑定的 v2 规则", evidence_new["all_rows_match_bound_policy"],
        evidence_new["row_checks"].map { |c| "#{c["id"]}=#{c["observed"]}" }.join(", "))

  old_by_id = evidence_old["readback_rows"].each_with_object({}) { |row, h| h[row["id"]] = row["phone"] }
  new_by_id = evidence_new["readback_rows"].each_with_object({}) { |row, h| h[row["id"]] = row["phone"] }
  same_text_rows = (old_by_id.keys & new_by_id.keys)
                   .select { |id| old_by_id[id] == new_by_id[id] }
                   .map { |id| { "id" => id, "phone" => old_by_id[id] } }

  check("存在碰巧展示相同文本的样本 SAME-01=10086",
        same_text_rows == [{ "id" => "SAME-01", "phone" => "10086" }],
        JSON.generate(same_text_rows))

  old_m001 = evidence_old["row_checks"].find { |c| c["id"] == "M-001" }
  new_m001 = evidence_new["row_checks"].find { |c| c["id"] == "M-001" }
  check("区分样本 M-001：A 读回为旧格式 138****8000", old_m001["observed"] == "138****8000", old_m001["observed"])
  check("区分样本 M-001：B 读回为新格式 138******00", new_m001["observed"] == "138******00", new_m001["observed"])
  check("M-001 在 A 中只匹配 v1 不匹配 v2",
        old_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v1" }["matches"] == true &&
          old_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v2" }["matches"] == false)
  check("M-001 在 B 中只匹配 v2 不匹配 v1",
        new_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v2" }["matches"] == true &&
          new_m001["policy_comparisons"].find { |c| c["version"] == "privacy-phone/v1" }["matches"] == false)
  check("SAME-01 在两份文件中都同时符合两版规则（巧合相同）",
        evidence_old["row_checks"].find { |c| c["id"] == "SAME-01" }["invariant_across_all_policies"] &&
          evidence_new["row_checks"].find { |c| c["id"] == "SAME-01" }["invariant_across_all_policies"])

  cross_file = {
    "same_text_rows" => same_text_rows,
    "files_distinct_identity" => {
      "old_sha256" => evidence_old["actual_sha256"],
      "new_sha256" => evidence_new["actual_sha256"],
      "equal" => evidence_old["actual_sha256"] == evidence_new["actual_sha256"]
    },
    "bound_basis_distinct" => {
      "old_policy_version" => evidence_old["bound_policy_version"],
      "old_policy_digest" => evidence_old["bound_policy_digest"],
      "old_approval_id" => evidence_old["approval_id"],
      "new_policy_version" => evidence_new["bound_policy_version"],
      "new_policy_digest" => evidence_new["bound_policy_digest"],
      "new_approval_id" => evidence_new["approval_id"]
    },
    "conclusion" => "相同可见文本不能单独推断规则；读回文件 SHA-256 身份 + 回执绑定的政策版本/摘要/批准才可区分原依据。"
  }

  # -------------------------------------------------------------------------
  # Phase 7: rollback to v1 and deliver file C under the rollback authorization.
  # -------------------------------------------------------------------------
  section("Phase 7 — 回退到旧政策 v1（回退批准 APR-PRIV-2026-1208-RB01）并生成 C")
  registry.rollback!(
    "privacy-phone/v1",
    authorization: approval_rollback,
    reason: "新政策导出出现异常信号，应急回退共享列规则"
  )
  phase("rollback_to_v1", registry_current: registry.current_version)
  check("回退后当前政策恢复为 v1", registry.current_version == "privacy-phone/v1")

  job_rollback = exporter.start("contacts_rollback_v1.csv", writer_id: "w-scenario-03-rollback-C")
  # Feed C in the same batch order as A so a successful rollback reproduces
  # the old-policy artifact byte-for-byte (only the approval chain differs).
  job_rollback << BATCH_ONE
  job_rollback << BATCH_TWO
  receipt_rollback = job_rollback.finish!
  phase("rollback_file_c_delivered", file: receipt_rollback.file_name)

  evidence_rollback = verifier.verify(receipt_rollback, sources_by_id: SOURCES_BY_ID)

  check("C 回执 delivered 且读回身份一致",
        receipt_rollback.delivered? && evidence_rollback["identity_match"])
  check("C 采用回退后的 v1 规则且全部单元格匹配", evidence_rollback["all_rows_match_bound_policy"])
  check("C 绑定的政策摘要与历史 A 的 v1 摘要完全一致",
        evidence_rollback["bound_policy_digest"] == evidence_old["bound_policy_digest"],
        "#{evidence_rollback["bound_policy_digest"]} == #{evidence_old["bound_policy_digest"]}")
  check("C 的交付批准是回退批准 RB01（区别于 A 的原始批准 0115）",
        receipt_rollback.approval&.dig("approval_id") == "APR-PRIV-2026-1208-RB01",
        receipt_rollback.approval&.dig("approval_id"))
  check("C 的政策记录仍保留 v1 原始批准链 reactivates=APR-PRIV-2026-0115-OLD",
        receipt_rollback.data.dig("policy", "approval", "approval_id") == "APR-PRIV-2026-0115-OLD" &&
          receipt_rollback.approval&.dig("reactivates") == "APR-PRIV-2026-0115-OLD")

  old_bytes = File.binread(exporter.published_path("contacts_old_policy_v1.csv"))
  rollback_bytes = File.binread(exporter.published_path("contacts_rollback_v1.csv"))
  check("回退产物 C 与历史 A 字节一致（同一规则+同一数据复现）", old_bytes == rollback_bytes,
        "A=#{Digest::SHA256.hexdigest(old_bytes)[0, 16]} C=#{Digest::SHA256.hexdigest(rollback_bytes)[0, 16]}")
  check("A 与 C 的回执身份/批准链不同（同一内容的两次交付）",
        receipt_old.data["receipt_id"] != receipt_rollback.data["receipt_id"] &&
          receipt_old.approval&.dig("approval_id") != receipt_rollback.approval&.dig("approval_id"))

  # Historical interpretation while the registry catalog retains every version:
  # even if the active pointer moves again, A's receipt resolves to v1.
  registry.switch!("privacy-phone/v2", authorization: approval_new, reason: "验证历史解释不依赖当前指针")
  historical = verifier.verify(receipt_old, sources_by_id: SOURCES_BY_ID)
  check("当前指针再次切到 v2 后，历史文件 A 仍按其绑定的 v1 解释并核对通过",
        historical["bound_policy_version"] == "privacy-phone/v1" && historical["all_rows_match_bound_policy"])
  registry.rollback!("privacy-phone/v1", authorization: approval_rollback, reason: "恢复回退态用于失败演练")

  # -------------------------------------------------------------------------
  # Phase 8: rollback state active; simulate a write failure for D.
  # -------------------------------------------------------------------------
  section("Phase 8 — 回退态下模拟一次写出失败 D，检查回执不得标注有效批准")
  job_failed = exporter.start(
    "contacts_failed_delivery.csv",
    writer_id: "w-scenario-04-failed-D",
    fault: { fail_after_bytes: 24 }
  )
  job_failed << SOURCE_ROWS
  phase("failed_write_d_started", pinned_policy: job_failed.policy.version,
        attempted_approval: job_failed.binding.authorization&.dig("approval_id"))

  receipt_failed = job_failed.finish!
  phase("failed_write_d_receipted", status: receipt_failed.status,
        receipt: File.basename(receipt_failed.path))

  failed_receipt_path = exporter.receipt_path_for("contacts_failed_delivery.csv", failed: true)
  failed_receipt_on_disk = JSON.parse(File.read(failed_receipt_path))
  delivered_receipt_path = exporter.receipt_path_for("contacts_failed_delivery.csv")
  public_failed_path = exporter.published_path("contacts_failed_delivery.csv")

  check("D 的回执状态为 failed", receipt_failed.failed? && failed_receipt_on_disk["status"] == "failed")
  check("失败回执的 approval 为 null（不给不完整文件标注批准）",
        receipt_failed.approval.nil? && failed_receipt_on_disk["approval"].nil?)
  check("失败回执 approval_attestation.valid == false",
        receipt_failed.approval_valid? == false &&
          failed_receipt_on_disk["approval_attestation"]["valid"] == false &&
          failed_receipt_on_disk["approval_attestation"]["status"] == "not_attested")
  check("失败原因记录为模拟 IO 写出错误",
        failed_receipt_on_disk["error"]["class"] == "Errno::EIO" &&
          failed_receipt_on_disk["error"]["message"].include?("simulated write failure"),
        failed_receipt_on_disk["error"]["class"])
  check("D 的公开 CSV 路径从未发布", !File.exist?(public_failed_path))
  check("D 没有 delivered 回执（只有 failed 回执）", !File.exist?(delivered_receipt_path) && File.exist?(failed_receipt_path))
  check("D 的部分字节被隔离保留为证据",
        !failed_receipt_on_disk.dig("partial_artifact", "path").nil? &&
          File.file?(File.join(OUTPUT_ROOT, failed_receipt_on_disk["partial_artifact"]["path"])) &&
          failed_receipt_on_disk["partial_artifact"]["byte_size"] > 0,
        failed_receipt_on_disk.dig("partial_artifact", "path"))
  check("D 尝试使用的政策仍是回退后的 v1（失败不改变规则绑定记录）",
        failed_receipt_on_disk.dig("policy", "version") == "privacy-phone/v1" &&
          failed_receipt_on_disk.dig("attempted_approval", "approval_id") == "APR-PRIV-2026-1208-RB01")

  partial_path = File.join(OUTPUT_ROOT, failed_receipt_on_disk["partial_artifact"]["path"])
  partial_text = File.read(partial_path)
  puts "  D 隔离的不完整文件 (#{failed_receipt_on_disk["partial_artifact"]["byte_size"]} bytes):"
  puts partial_text.lines.map { |line| "      | #{line.chomp}" }.join("\n")
  check("隔离的部分文件只含表头与截断行，不是完整成品",
        partial_text.start_with?("id,phone\n") && !partial_text.include?("186******") &&
          !partial_text.include?("186****1234"))

  audit_events = exporter.audit.events
  failed_audit = audit_events.reverse.find { |event| event["event"] == "write_failed" }
  check("审计日志记录 write_failed 且 approval_valid=false",
        failed_audit && failed_audit["approval_valid"] == false &&
          failed_audit["attempted_approval_id"] == "APR-PRIV-2026-1208-RB01")
  delivered_audit_count = audit_events.count { |event| event["event"] == "write_delivered" }
  check("审计日志恰好记录 3 次成功交付（A/B/C）", delivered_audit_count == 3, "count=#{delivered_audit_count}")

  # -------------------------------------------------------------------------
  # Persist read-back evidence, manifest and human-readable report.
  # -------------------------------------------------------------------------
  readback_report = {
    "scenario_id" => "FB-20261208-WORK-58614",
    "generated_at" => PE.iso8601(Time.now),
    "field" => FIELD,
    "files" => {
      "old_v1_A" => evidence_old,
      "new_v2_B" => evidence_new,
      "rollback_v1_C" => evidence_rollback
    },
    "cross_file_same_text" => cross_file,
    "failed_D" => {
      "receipt" => failed_receipt_on_disk,
      "partial_artifact_text" => partial_text
    }
  }
  File.open(File.join(OUTPUT_ROOT, "evidence", "readback_evidence.json"), "w:UTF-8") do |file|
    file.write(JSON.pretty_generate(readback_report, ascii_only: false))
  end

  artifact_index = [
    { "role" => "public_delivered", "label" => "A 旧规则（切换前启动，交错完成）",
      "csv" => "csv/contacts_old_policy_v1.csv", "receipt" => "receipts/contacts_old_policy_v1.receipt.json",
      "policy_version" => receipt_old.policy_version, "policy_digest" => receipt_old.data.dig("policy", "policy_digest"),
      "approval_id" => receipt_old.approval&.dig("approval_id"), "sha256" => receipt_old.sha256 },
    { "role" => "public_delivered", "label" => "B 新规则（切换后启动）",
      "csv" => "csv/contacts_new_policy_v2.csv", "receipt" => "receipts/contacts_new_policy_v2.receipt.json",
      "policy_version" => receipt_new.policy_version, "policy_digest" => receipt_new.data.dig("policy", "policy_digest"),
      "approval_id" => receipt_new.approval&.dig("approval_id"), "sha256" => receipt_new.sha256 },
    { "role" => "public_delivered", "label" => "C 回退后旧规则（回退批准）",
      "csv" => "csv/contacts_rollback_v1.csv", "receipt" => "receipts/contacts_rollback_v1.receipt.json",
      "policy_version" => receipt_rollback.policy_version, "policy_digest" => receipt_rollback.data.dig("policy", "policy_digest"),
      "approval_id" => receipt_rollback.approval&.dig("approval_id"), "sha256" => receipt_rollback.sha256 },
    { "role" => "failed_not_published", "label" => "D 写出失败（无有效批准回执）",
      "csv" => "csv/contacts_failed_delivery.csv (never published)",
      "receipt" => "receipts/contacts_failed_delivery.failed-receipt.json",
      "partial" => failed_receipt_on_disk.dig("partial_artifact", "path"),
      "attempted_policy_version" => failed_receipt_on_disk.dig("policy", "version"),
      "attempted_approval_id" => failed_receipt_on_disk.dig("attempted_approval", "approval_id"),
      "approval_attestation_valid" => false }
  ]

  manifest = {
    "scenario_id" => "FB-20261208-WORK-58614",
    "title" => "隐私导出策略升级保留历史可核查状态",
    "generated_at" => PE.iso8601(Time.now),
    "output_root" => OUTPUT_ROOT,
    "library" => "SmarterCSV::PolicyExport (lib/smarter_csv/policy_export.rb) on SmarterCSV::Writer",
    "policies" => [policy_v1.to_h, policy_v2.to_h],
    "artifacts" => artifact_index,
    "checks" => CHECKS,
    "audit_events" => audit_events,
    "evidence_files" => [
      "evidence/readback_evidence.json",
      "evidence/scenario_report.md",
      "audit-log.ndjson",
      "manifest.json"
    ]
  }
  File.open(File.join(OUTPUT_ROOT, "manifest.json"), "w:UTF-8") do |file|
    file.write(JSON.pretty_generate(manifest, ascii_only: false))
  end

  write_markdown_report(manifest, readback_report, cross_file, CHECKS)

  section("结果汇总")
  passed = CHECKS.count { |check| check["passed"] }
  puts "  检查项 #{passed}/#{CHECKS.size} 通过"
  CHECKS.reject { |check| check["passed"] }.each { |check| puts "  UNRESOLVED: #{check["name"]} — #{check["detail"]}" }
  puts "  证据目录: #{OUTPUT_ROOT}"
  puts "  清单:     #{File.join(OUTPUT_ROOT, "manifest.json")}"
  puts "  读回证据: #{File.join(OUTPUT_ROOT, "evidence", "readback_evidence.json")}"

  exit(passed == CHECKS.size ? 0 : 1)
rescue StandardError => error
  puts "\nSCENARIO ERROR: #{error.class}: #{error.message}"
  puts error.backtrace.first(12).join("\n")
  exit 2
end
