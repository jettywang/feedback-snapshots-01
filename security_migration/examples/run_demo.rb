#!/usr/bin/env ruby
# frozen_string_literal: true

# 安全配置新旧键迁移接入 · 真实读取演示
#
# 运行方式（仅标准库，核心三场景 + 回退 + 反例对照）：
#   ruby security_migration/examples/run_demo.rb
#
# 含 dry-configurable 桥接的完整演示（仓库已提供 .feedback 测试环境）：
#   .feedback/bundle-env exec ruby -Ilib -Isecurity_migration/lib \
#     security_migration/examples/run_demo.rb
#
# 脚本末尾自带断言：任何与三份配置真实解析结果不符的情况都会以非零状态退出。

require "fileutils"

PACKAGE_ROOT = File.expand_path("..", __dir__)
WORKSPACE_ROOT = File.expand_path("../..", PACKAGE_ROOT)
$LOAD_PATH.unshift(File.join(PACKAGE_ROOT, "lib"))
$LOAD_PATH.unshift(File.join(WORKSPACE_ROOT, "lib"))

require "security_migration"

CONFIGS_DIR = File.join(__dir__, "configs")
LEDGER_PATH = File.join(__dir__, "approvals", "security-approvals.json")

$pass_count = 0
$failures = []

def check(description, condition)
  if condition
    puts "  [PASS] #{description}"
    $pass_count += 1
  else
    puts "  [FAIL] #{description}"
    $failures << description
  end
end

def format_value(value)
  case value
  when Array
    "[#{value.map { |item| format_value(item) }.join(", ")}]"
  when String
    value.inspect
  when true, false, nil
    value.inspect
  else
    value.to_s
  end
end

def state_zh(state)
  {
    default_only: "仅默认值",
    legacy_only: "仅旧键",
    new_only: "仅新键",
    dual_write_consistent: "双写一致",
    conflict_fallback_legacy: "冲突·回退旧键",
    conflict_fallback_new: "冲突·采用新键",
    conflict_policy_custom: "冲突·自定义策略"
  }.fetch(state, state.to_s)
end

def approval_zh(decision)
  link = decision.approval
  return "#{decision.approval_state}（无批准链接）" if link.nil?

  carried = link.carried? ? "，继承自 #{link.carried_from}" : "，来源登记一致"
  "#{link.approval_id}（#{link.approver}#{carried}）"
end

def print_decision(decision)
  src = decision.selected_source
  puts "    - #{decision.canonical_key}  [#{decision.label}]"
  puts "        迁移状态 : #{state_zh(decision.state)}"
  puts "        生效值   : #{format_value(decision.effective_value)}"
  puts "        采用来源 : #{src.origin_label} key=#{src.key} explicit=#{src.explicit?}"
  puts "        审批状态 : #{decision.approval_state} -> #{approval_zh(decision)}"
  decision.sources.each do |source|
    marker = source.equal?(src) ? "*" : " "
    appr = decision.approval_for(source)
    appr_text = appr ? appr.approval_id + (appr.carried? ? "(继承)" : "") : "-"
    puts "          #{marker}候选 #{source.origin_label.ljust(6)} #{source.key.ljust(34)} " \
         "explicit=#{source.explicit?.to_s.ljust(5)} value=#{format_value(source.value).ljust(60)} 批准=#{appr_text}"
  end
  if decision.conflict?
    conflict = decision.conflict
    legacy = conflict.conflicting_legacy_source
    puts "        ! 冲突明细: 新键 #{conflict.new_source.key}=#{format_value(conflict.new_source.value)}"
    puts "                  旧键 #{legacy.key}=#{format_value(legacy.value)}"
    puts "                  策略=#{conflict.policy} 动作=#{conflict.action} 采用=#{conflict.selected_source.key}"
    puts "                  新侧批准=#{decision.approval_for(conflict.new_source)&.approval_id || '无'}" \
         " | 旧侧批准=#{decision.approval_for(legacy)&.approval_id || '无'}"
  end
  decision.warnings.each { |warning| puts "        ! 告警: #{warning}" }
end

def naive_value_only_view(document)
  # 反例对照用的“朴素按值合并”：缺失的新键直接用默认值补齐，再比两侧值。
  view = {}
  SecurityMigration::Registry.mappings.each do |mapping|
    new_present = document.present?(mapping.canonical_path)
    new_value = new_present ? document.dig(mapping.canonical_path) : mapping.default
    legacy_key = mapping.primary_legacy_key
    legacy_present = document.key_present?(legacy_key)
    next unless legacy_present

    legacy_value = document.dig([legacy_key])
    view[mapping.canonical_key] = {
      naive_dual_write: legacy_value == new_value,
      new_side_was_default: !new_present,
      legacy_value: legacy_value,
      new_effective: new_value
    }
  end
  view
end

puts "=" * 92
puts "安全配置迁移接入 · 三份小配置真实读取 + 回退批准保持演练"
puts "Ruby #{RUBY_VERSION} | 包: security_migration #{SecurityMigration::VERSION}"
puts "配置目录: #{CONFIGS_DIR}"
puts "批准台账: #{LEDGER_PATH}"
puts "=" * 92

ledger = SecurityMigration::ApprovalLedger.load(LEDGER_PATH)
resolver = SecurityMigration::Resolver.new(ledger: ledger, conflict_policy: :legacy)

scenarios = {
  "01_legacy_only" => "三份配置之一：旧键（服务未升级）",
  "02_dual_write" => "三份配置之二：同值双写（过渡期双写）",
  "03_conflict" => "三份配置之三：冲突（新旧各自显式声明）"
}

results = {}
scenarios.each do |file_stem, title|
  path = File.join(CONFIGS_DIR, "#{file_stem}.yml")
  resolution = resolver.resolve_file(path)
  results[file_stem] = resolution
  puts
  puts "-" * 92
  puts "# #{title}"
  puts "文件: examples/configs/#{file_stem}.yml"
  puts "发布门禁 new_release_ready? = #{resolution.new_release_ready?}（冲突数 #{resolution.conflicts.size}）"
  resolution.each { |decision| print_decision(decision) }
  resolution.release_blockers.each do |blocker|
    puts "    [门禁阻断] #{blocker[:canonical_key]}: #{blocker[:message]}"
    puts "               新侧批准=#{blocker[:new_approval_id] || '无'} 旧侧批准=#{blocker[:legacy_approval_id] || '无'}"
  end
end

# ---------------------------------------------------------------------------
# 反例对照：旧键显式等于“新默认”时，按值合并会把默认来源误判成双写
# ---------------------------------------------------------------------------
puts
puts "-" * 92
puts "反例对照 · 旧键显式等于新默认（以 01_legacy_only 为例）"
naive = naive_value_only_view(results["01_legacy_only"].document)
naive.each do |key, finding|
  adapter_decision = results["01_legacy_only"][key]
  naive_conclusion = finding[:naive_dual_write] ? "按值合并误判: 两处等值 => 双写/迁移完成" : "按值合并: 不一致"
  adapter_conclusion = "接入层: state=#{adapter_decision.state}, 新键显式存在=#{adapter_decision.new_key_present?}"
  puts "  #{key}"
  puts "    旧键值=#{format_value(finding[:legacy_value])}  新侧参与比较的值=#{format_value(finding[:new_effective])}" \
       "（新键是否真的写出=#{!finding[:new_side_was_default]}, 否则该值来自默认）"
  puts "    朴素按值读法 : #{naive_conclusion}"
  puts "    来源感知读法 : #{adapter_conclusion}"
end

# ---------------------------------------------------------------------------
# 回退演练：02 新键获批 -> 04 回退为旧键，同一台账下批准如何保持
# ---------------------------------------------------------------------------
puts
puts "-" * 92
puts "回退演练 · 02（新子节双写并获批） -> 04（撤回新子节、回退旧键），批准台账不变"
r02 = results["02_dual_write"]
r04 = resolver.resolve_file(File.join(CONFIGS_DIR, "04_rollback.yml"))
results["04_rollback"] = r04
puts format("  %-38s | %-30s | %-46s", "设置项", "02 新键读取的批准", "04 回退旧键读取的批准")
puts "  " + "-" * 120
SecurityMigration::Registry.mappings.each do |mapping|
  d02 = r02[mapping.canonical_key]
  d04 = r04[mapping.canonical_key]
  a02 = d02.approval
  a04 = d04.approval
  left = "#{d02.selected_source.key} -> #{a02&.approval_id}"
  right = "#{d04.selected_source.key} -> #{a04&.approval_id}" +
          (a04&.carried? ? "（继承自 #{a04.carried_from}）" : "（旧键直接登记）")
  puts format("  %-38s | %-30s | %-46s", mapping.canonical_key, left, right)
end
puts
puts "  关键保持证据（TLS 最低版本）:"
tls02 = r02["security.tls.min_version"]
tls04 = r04["security.tls.min_version"]
puts "    02: 读取来源 #{tls02.selected_source.key}，批准 #{tls02.approval.approval_id}（登记来源 #{tls02.approval.registered_key}）"
puts "    04: 读取来源 #{tls04.selected_source.key}，批准 #{tls04.approval.approval_id}" \
     "，carried=#{tls04.approval.carried?}，原登记来源=#{tls04.approval.carried_from}"
puts "    => 回退后旧键 tls_min_version=TLSv1.3 仍由同一批准 #{tls04.approval.approval_id} 覆盖，批准源未丢失。"

# ---------------------------------------------------------------------------
# Dry::Configurable 桥接（仅在能加载仓库 dry-configurable 时执行）
# ---------------------------------------------------------------------------
dry_available = false
begin
  require "security_migration/dry_configurable_bridge"
  dry_available = true
rescue LoadError => e
  puts
  puts "-" * 92
  puts "Dry::Configurable 桥接段跳过：#{e.message}"
  puts "  如需查看接入 dry-configurable 新子节的真实读取，请运行："
  puts "  .feedback/bundle-env exec ruby -Ilib -Isecurity_migration/lib security_migration/examples/run_demo.rb"
end

if dry_available
  puts
  puts "-" * 92
  puts "Dry::Configurable 接入 · 把解析结果写入真实的 security 新子节（仅用公开 DSL/config API）"
  %w[01_legacy_only 02_dual_write 03_conflict 04_rollback].each do |stem|
    resolution = results[stem] || resolver.resolve_file(File.join(CONFIGS_DIR, "#{stem}.yml"))
    host = SecurityMigration::DryConfigurableBridge.build_and_apply(resolution)
    sec = host.config.security
    puts "  [#{stem}] config.security.tls.min_version=#{sec.tls.min_version.inspect}" \
         " hsts.enabled=#{sec.hsts.enabled.inspect}" \
         " session.timeout_seconds=#{sec.session.timeout_seconds.inspect}" \
         " tls.ciphers=#{sec.tls.ciphers.length} 项"
  end
  host03 = SecurityMigration::DryConfigurableBridge.build_and_apply(results["03_conflict"])
  puts "  冲突场景写入新子节的是回退值: security.tls.min_version=#{host03.config.security.tls.min_version.inspect}" \
       "（不是新键的 \"TLSv1.3\"）"
  fresh_host = SecurityMigration::DryConfigurableBridge.build_host
  puts "  未应用配置的新宿主默认值: security.tls.min_version=#{fresh_host.config.security.tls.min_version.inspect}" \
       " configured?(min_version)=#{fresh_host.config.security.tls.configured?(:min_version)}"
end

# ---------------------------------------------------------------------------
# 内置断言：把“真实读取结果”固化为可执行验收
# ---------------------------------------------------------------------------
puts
puts "=" * 92
puts "内置断言（验收口径）"
puts "=" * 92

r01 = results["01_legacy_only"]
r03 = results["03_conflict"]

check("01 旧键场景: 四项均为 legacy_only",
      r01.decisions.all? { |d| d.state == :legacy_only })
check("01 TLS 生效值取自旧键 TLSv1.2",
      r01["security.tls.min_version"].effective_value == "TLSv1.2" &&
      r01["security.tls.min_version"].selected_source.origin == SecurityMigration::Origin::LEGACY_KEY)
check("01 新键未显式写出（不能因等于默认而确认）",
      r01["security.tls.min_version"].new_key_present? == false)
check("01 存在 explicit=false 的默认候选",
      r01["security.tls.min_version"].default_source.explicit? == false)
check("01 旧键值命中旧治理批准 APR-OLD-TLS-001",
      r01["security.tls.min_version"].approval&.approval_id == "APR-OLD-TLS-001")
check("01 发布门禁放行（无冲突）", r01.new_release_ready? == true)

check("反例对照: 朴素按值合并会把 01 的 TLS 误判为双写",
      naive["security.tls.min_version"][:naive_dual_write] == true &&
      naive["security.tls.min_version"][:new_side_was_default] == true)
check("反例对照: 来源感知接入层不承认 01 存在双写",
      r01["security.tls.min_version"].dual_write? == false)

check("02 双写场景: 四项均为 dual_write_consistent",
      r02.decisions.all? { |d| d.dual_write? })
check("02 TLS 两处显式同值 TLSv1.3 且采用新键来源",
      r02["security.tls.min_version"].effective_value == "TLSv1.3" &&
      r02["security.tls.min_version"].selected_source.key == "security.tls.min_version" &&
      r02["security.tls.min_version"].new_key_source&.explicit? == true)
check("02 新键值命中新批准 APR-NEW-TLS-002（非继承）",
      r02["security.tls.min_version"].approval&.approval_id == "APR-NEW-TLS-002" &&
      r02["security.tls.min_version"].approval.carried? == false)
check("02 发布门禁放行", r02.new_release_ready? == true)

check("03 冲突场景: 四项均检测到冲突并回退旧键",
      r03.decisions.all? { |d| d.conflict? && d.conflict.action == :fallback_to_legacy })
check("03 TLS 冲突: 运行时生效旧值 TLSv1.2（旧服务拿对值）",
      r03["security.tls.min_version"].effective_value == "TLSv1.2")
check("03 TLS 冲突两侧各自获批: APR-OLD-TLS-001 vs APR-NEW-TLS-002",
      r03["security.tls.min_version"].approval_for("tls_min_version")&.approval_id == "APR-OLD-TLS-001" &&
      r03["security.tls.min_version"].approval_for("security.tls.min_version")&.approval_id == "APR-NEW-TLS-002")
check("03 HSTS 冲突新侧 false 命中例外批准 APR-NEW-HSTS-003",
      r03["security.hsts.enabled"].approval_for("security.hsts.enabled")&.approval_id == "APR-NEW-HSTS-003")
check("03 发布门禁关闭且给出 4 条阻断（冲突不带入新发布）",
      r03.new_release_ready? == false && r03.release_blockers.size == 4)
check("03 :raise 策略会抛出 ConflictError 并携带冲突",
      begin
        SecurityMigration::Resolver.new(ledger: ledger, conflict_policy: :raise)
          .resolve_file(File.join(CONFIGS_DIR, "03_conflict.yml"))
        false
      rescue SecurityMigration::ConflictError => e
        e.conflict.canonical_key == "security.tls.min_version"
      end)

check("04 回退场景: 四项均只有旧键来源",
      r04.decisions.all? { |d| d.state == :legacy_only })
check("04 TLS 回退值为已批准加固值 TLSv1.3",
      r04["security.tls.min_version"].effective_value == "TLSv1.3")
check("04 新键批准 APR-NEW-TLS-002 经键族继承保持到旧键读取（同一批准 ID）",
      r04["security.tls.min_version"].approval&.approval_id == "APR-NEW-TLS-002" &&
      r04["security.tls.min_version"].approval.carried? == true &&
      r04["security.tls.min_version"].approval.carried_from == "security.tls.min_version" &&
      r02["security.tls.min_version"].approval.approval_id == r04["security.tls.min_version"].approval.approval_id)
check("04 套件与超时同样继承新批准（APR-NEW-CIPHER-002 / APR-NEW-SESS-002）",
      r04["security.tls.ciphers"].approval&.approval_id == "APR-NEW-CIPHER-002" &&
      r04["security.session.timeout_seconds"].approval&.approval_id == "APR-NEW-SESS-002")
check("04 HSTS 旧键存在直接登记的旧批准时优先精确匹配 APR-OLD-HSTS-001",
      r04["security.hsts.enabled"].approval&.approval_id == "APR-OLD-HSTS-001" &&
      r04["security.hsts.enabled"].approval.carried? == false)
check("04 回退后发布门禁放行", r04.new_release_ready? == true)

empty_doc = SecurityMigration::Document.parse_yaml("--- {}\n", source: "<empty>")
r_empty = SecurityMigration::Resolver.new(ledger: ledger).resolve(empty_doc)
check("空配置: 全部决策为 default_only 且审批状态为 default_unapproved",
      r_empty.decisions.all? { |d| d.state == :default_only && d.approval_state == SecurityMigration::ApprovalState::DEFAULT_UNAPPROVED })
check("空配置: 默认值继续保留旧程序模式（TLSv1.2 / HSTS off / 1800）",
      r_empty["security.tls.min_version"].effective_value == "TLSv1.2" &&
      r_empty["security.hsts.enabled"].effective_value == false &&
      r_empty["security.session.timeout_seconds"].effective_value == 1800)

if dry_available
  host01 = SecurityMigration::DryConfigurableBridge.build_and_apply(r01)
  host02 = SecurityMigration::DryConfigurableBridge.build_and_apply(r02)
  host03 = SecurityMigration::DryConfigurableBridge.build_and_apply(r03)
  check("Dry 桥接: 01 旧键结果写入新子节且读取一致",
        host01.config.security.tls.min_version == "TLSv1.2" &&
        host01.config.security.hsts.enabled == true)
  check("Dry 桥接: 02 新子节读取加固值 TLSv1.3/900",
        host02.config.security.tls.min_version == "TLSv1.3" &&
        host02.config.security.session.timeout_seconds == 900)
  check("Dry 桥接: 03 冲突写入新子节的是回退旧值而非新键冲突值",
        host03.config.security.tls.min_version == "TLSv1.2" &&
        host03.config.security.hsts.enabled == true &&
        host03.config.security.session.timeout_seconds == 1200)
  check("Dry 契约: 应用后标量设置 configured? 为 true，全新宿主默认读取为 false",
        host03.config.security.tls.configured?(:min_version) == true &&
        SecurityMigration::DryConfigurableBridge.build_host.config.security.tls.configured?(:min_version) == false)
end

puts
puts "=" * 92
puts "断言结果: #{$pass_count} 通过, #{$failures.size} 失败"
if $failures.empty?
  puts "全部验收断言通过。"
  exit 0
else
  puts "失败项:"
  $failures.each { |item| puts "  - #{item}" }
  exit 1
end
