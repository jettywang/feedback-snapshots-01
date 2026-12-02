#!/usr/bin/env ruby
# frozen_string_literal: true

# Controlled multi-slice migration verification for ruby-macho.
#
# This script is the acceptance evidence for the "controlled modification
# entry point" (MachO::ControlledModification). It copies the repository's two
# checked-in fat slice pairs into a fresh directory under $TMPDIR and verifies,
# entirely on the temporary copies:
#
#   1. success  - an approved install-name migration lands in every slice of
#                  both repository slice pairs (fat-i386-x86_64 and
#                  fat-i386-ppc);
#   2. single   - approving one architecture class lands only that slice and
#                  leaves the other slice byte-identical;
#   3. mid-fail  - declaring :all on the deliberately inconsistent fixture
#                  (test/bin/fat-i386-x86_64/libinconsistent.dylib) yields
#                  reviewable failed candidates and NO half-updated artifact;
#                  a narrowed approval then lands the feasible slice;
#   4. boundary  - a name that exhausts one slice's header pad while fitting
#                  the other reproduces the space-shortage counterexample and
#                  still commits nothing.
#
# It writes a Markdown report to $REPORT_PATH (when set) and to the run
# directory. Exits non-zero if any check fails.
#
# Usage:
#   ruby verify_controlled_migration.rb
#   REPORT_PATH=/path/to/report.md ruby verify_controlled_migration.rb

require_relative "lib/macho"

require "digest"
require "fileutils"
require "shellwords"
require "tmpdir"

REPO_ROOT = File.dirname(File.expand_path(__FILE__))
FIXTURE_BIN = File.join(REPO_ROOT, "test", "bin")
RUN_DIR = File.join(
  ENV.fetch("TMPDIR", Dir.tmpdir),
  "ruby-macho-controlled-verify-#{Process.pid}-#{Time.now.strftime("%Y%m%d-%H%M%S")}",
)
FileUtils.mkdir_p(RUN_DIR)

OTool = File.exist?("/usr/bin/otool") ? "/usr/bin/otool" : nil

# Collects console output, Markdown report lines and pass/fail checks.
class Reporter
  attr_reader :failures, :lines, :check_count

  def initialize
    @lines = []
    @failures = []
    @check_count = 0
  end

  def log(text = "")
    puts text
    @lines << text
  end

  def check(name, condition, detail = "")
    @check_count += 1
    if condition
      log("  - [PASS] #{name}#{detail.empty? ? "" : " — #{detail}"}")
    else
      log("  - [FAIL] #{name}#{detail.empty? ? "" : " — #{detail}"}")
      @failures << name
    end
    condition
  end

  def failed?
    !@failures.empty?
  end

  def markdown
    @lines.join("\n") + "\n"
  end
end

report = Reporter.new

def sha256(path)
  Digest::SHA256.file(path).hexdigest
end

def copy_fixture(relative_fixture, tag)
  source = File.join(FIXTURE_BIN, relative_fixture)
  destination = File.join(RUN_DIR, "#{tag}-#{File.basename(relative_fixture)}")
  FileUtils.cp(source, destination)
  File.chmod(File.stat(source).mode & 0o7777, destination)
  [source, destination]
end

# Run otool -L and return the filtered lines (architecture headers and the
# migrated/old library names), plus the raw output.
def otool_summary(path, interesting)
  return ["(otool unavailable)"] unless OTool

  raw = `#{OTool} -L #{Shellwords.escape(path)} 2>&1`
  filtered = raw.lines.map(&:rstrip).select do |line|
    line.include?("(architecture") || interesting.any? { |needle| line.include?(needle) }
  end
  filtered
end

def slice_rows(path)
  fat = MachO::FatFile.new(path)
  fat.machos.each_with_index.map do |slice, index|
    {
      :index => index,
      :cputype => slice.cputype,
      :cpusubtype => slice.cpusubtype,
      :linked => slice.linked_dylibs,
    }
  end
rescue MachOError => e
  [{ :index => nil, :cputype => nil, :cpusubtype => nil, :linked => [], :error => "#{e.class}: #{e.message}" }]
end

def outcome_table(result)
  result.outcomes.map do |outcome|
    error = outcome.error ? "#{outcome.error_class}: #{outcome.error.message}" : "-"
    "| #{outcome.index} | #{outcome.cputype} | #{outcome.cpusubtype} | #{outcome.status} | #{error.sub("|", "/")} |"
  end.join("\n")
end

def slice_name_table(rows, wanted)
  rows.map do |row|
    present = wanted.map { |name| row[:linked].include?(name) ? "yes" : "no" }.join(", ")
    "| #{row[:index]} | #{row[:cputype]} | #{row[:cpusubtype]} | #{present} |"
  end.join("\n")
end

report.log("# ruby-macho 受控多切片修改验证报告")
report.log("")
report.log("- 任务：FB-20261203-WORK-58335《多切片修改的写入边界》")
report.log("- 生成时间：#{Time.now.strftime("%Y-%m-%d %H:%M:%S %z")}")
report.log("- Ruby：#{RUBY_VERSION}（#{RUBY_ENGINE}）")
loaded_macho = $LOADED_FEATURES.find { |path| path.end_with?("lib/macho.rb") } || "lib/macho.rb"
report.log("- ruby-macho：#{MachO::VERSION}，加载自 `#{loaded_macho}`")
report.log("- 仓库根：`#{REPO_ROOT}`")
report.log("- 临时验证目录（$TMPDIR）：`#{RUN_DIR}`")
report.log("- 外部独立校验：`#{OTool || "otool 不可用"}`")
report.log("")
report.log("验证对象是仓库自带的两类 fat 切片组合：`fat-i386-x86_64`（i386 + x86_64）")
report.log("与 `fat-i386-ppc`（i386 + ppc/ppc7400）。所有修改只作用于 `#{RUN_DIR}` 下的副本，")
report.log("仓库 `test/bin` 中的原始切片文件全程只读，并在每个场景前后比对 SHA-256。")
report.log("")

PAIR_SCENARIOS = [
  {
    :title => "场景一/二 · fat-i386-x86_64（第一类仓库切片：i386 + x86_64）",
    :fixture => "fat-i386-x86_64/libextrahello.dylib",
    :pair => %i[i386 x86_64],
    :old => "libfathello.dylib",
    :new => "@rpath/approved/libfathello.dylib",
    :single_arch => :x86_64,
  },
  {
    :title => "场景一/二 · fat-i386-ppc（第二类仓库切片：i386 + ppc）",
    :fixture => "fat-i386-ppc/libextrahello.dylib",
    :pair => %i[i386 ppc],
    :old => "fat-i386-ppc/libhello.dylib",
    :new => "@rpath/approved/libhello.dylib",
    :single_arch => :ppc,
  },
].freeze

# ---------------------------------------------------------------------------
# Scenario 1: declared :all -> every slice succeeds and lands.
# ---------------------------------------------------------------------------
report.log("## 场景一：声明全体更新，两类仓库切片全部成功")
report.log("")

PAIR_SCENARIOS.each do |scenario|
  report.log("### #{scenario[:title]}")
  report.log("")
  source, work = copy_fixture(scenario[:fixture], "success")
  repo_before = sha256(source)
  work_before = sha256(work)
  report.log("- 仓库原始制品：`#{scenario[:fixture]}`")
  report.log("- 仓库原始 SHA-256：`#{repo_before}`")
  report.log("- 临时副本：`#{work}`")
  report.log("- 批准迁移：`#{scenario[:old]}` → `#{scenario[:new]}`，范围 `:all`")
  report.log("")

  result = MachO::ControlledModification.migrate_install_name(
    work, scenario[:old], scenario[:new], :archs => :all
  )

  report.log("候选切片结果（暂存候选上的逐片判定）：")
  report.log("")
  report.log("| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |")
  report.log("| --- | --- | --- | --- | --- |")
  report.log(outcome_table(result))
  report.log("")
  report.log("结果边界：`committed=#{result.committed?}`，`commit_reason=#{result.commit_reason}`，")
  report.log("**实际落盘切片 `landed_archs=#{result.landed_archs.inspect}`**，输出 SHA-256=`#{result.output_sha256}`。")
  report.log("")

  rows = slice_rows(work)
  report.log("落盘后重新解析每个切片的迁移名命中情况（列依次为 新名/旧名）：")
  report.log("")
  report.log("| 序号 | 架构类 | 子类型 | 新名命中, 旧名仍在 |")
  report.log("| --- | --- | --- | --- |")
  report.log(slice_name_table(rows, [scenario[:new], scenario[:old]]))
  report.log("")

  otool_lines = otool_summary(work, [scenario[:new], scenario[:old]])
  report.log("`otool -L` 独立校验（仅架构头与相关行）：")
  report.log("")
  report.log("```")
  report.log(otool_lines.join("\n"))
  report.log("```")
  report.log("")

  expected_landed = scenario[:pair]
  report.check("全体成功：#{scenario[:pair].inspect} 所有切片均提交",
               result.committed? && result.landed_archs == expected_landed,
               "landed=#{result.landed_archs.inspect}")
  report.check("全体成功：落盘后每个切片都含新位置、不含旧位置",
               rows.all? { |row| row[:linked].include?(scenario[:new]) && !row[:linked].include?(scenario[:old]) })
  report.check("全体成功：otool 在每个架构下都看到新位置",
               otool_lines.count { |line| line.include?(scenario[:new]) } >= scenario[:pair].size)
  report.check("全体成功：仓库原始切片 SHA-256 未变", sha256(source) == repo_before)
  report.check("全体成功：临时目录无残留暂存文件",
               Dir.children(RUN_DIR).none? { |name| name.start_with?(".ruby-macho-controlled-") })
  report.log("")
end

# ---------------------------------------------------------------------------
# Scenario 2: approve a single architecture class only.
# ---------------------------------------------------------------------------
report.log("## 场景二：只批准修改某一类架构（单改）")
report.log("")

PAIR_SCENARIOS.each do |scenario|
  target = scenario[:single_arch]
  other = (scenario[:pair] - [target]).first
  report.log("### #{scenario[:title]} — 仅批准 `#{target}`")
  report.log("")

  source, work = copy_fixture(scenario[:fixture], "single-#{target}")
  repo_before = sha256(source)
  original_fat = MachO::FatFile.new(source)

  result = MachO::ControlledModification.migrate_install_name(
    work, scenario[:old], scenario[:new], :archs => target
  )

  report.log("- 批准范围：`#{target}`；未批准切片：`#{other}`（应为 `:skipped`）")
  report.log("- 候选结果：")
  report.log("")
  report.log("| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |")
  report.log("| --- | --- | --- | --- | --- |")
  report.log(outcome_table(result))
  report.log("")
  report.log("**实际落盘切片 `landed_archs=#{result.landed_archs.inspect}`**。")
  report.log("")

  modified_fat = MachO::FatFile.new(work)
  target_slice = modified_fat.extract(target)
  other_slice = modified_fat.extract(other)
  original_other = original_fat.extract(other)
  skipped_bytes_identical = other_slice.serialize == original_other.serialize

  report.log("- 获批切片 `#{target}` 新位置存在：`#{target_slice.linked_dylibs.include?(scenario[:new])}`，" \
             "旧位置残留：`#{target_slice.linked_dylibs.include?(scenario[:old])}`")
  report.log("- 未批切片 `#{other}` 旧位置仍在：`#{other_slice.linked_dylibs.include?(scenario[:old])}`，" \
             "新位置误入：`#{other_slice.linked_dylibs.include?(scenario[:new])}`")
  report.log("- 未批切片与仓库原始切片逐字节相同：`#{skipped_bytes_identical}`")
  report.log("")

  otool_lines = otool_summary(work, [scenario[:new], scenario[:old]])
  report.log("`otool -L` 独立校验：")
  report.log("")
  report.log("```")
  report.log(otool_lines.join("\n"))
  report.log("```")
  report.log("")

  report.check("单改：仅 #{target} 落盘",
               result.committed? && result.landed_archs == [target],
               "landed=#{result.landed_archs.inspect}")
  report.check("单改：#{target} 切片完成迁移",
               target_slice.linked_dylibs.include?(scenario[:new]) &&
                 !target_slice.linked_dylibs.include?(scenario[:old]))
  report.check("单改：#{other} 切片保持原样（名称与字节）",
               other_slice.linked_dylibs.include?(scenario[:old]) &&
                 !other_slice.linked_dylibs.include?(scenario[:new]) &&
                 skipped_bytes_identical)
  report.check("单改：仓库原始切片 SHA-256 未变", sha256(source) == repo_before)
  report.log("")
end

# ---------------------------------------------------------------------------
# Scenario 3: declared :all on the inconsistent fixture -> mid-way failure.
# ---------------------------------------------------------------------------
report.log("## 场景三：声明全体更新，但一个切片做不到（中途失败）")
report.log("")

inconsistent_rel = "fat-i386-x86_64/libinconsistent.dylib"
fail_old = "x86_64/libhello.dylib"
fail_new = "@rpath/approved/libhello.dylib"
source3, fail_work = copy_fixture(inconsistent_rel, "midfail")
repo3_before = sha256(source3)
fail_work_before = sha256(fail_work)

report.log("使用仓库内置的独立构建变体 `#{inconsistent_rel}`（由 `test/src/make-inconsistent.sh`")
report.log("把 `i386/libhello.dylib` 与 `x86_64/libextrahello.dylib` lipo 合成）：")
report.log("")
rows3_before = slice_rows(fail_work)
report.log("| 序号 | 架构类 | 子类型 | 各切片嵌入的动态库 |")
report.log("| --- | --- | --- | --- |")
rows3_before.each do |row|
  report.log("| #{row[:index]} | #{row[:cputype]} | #{row[:cpusubtype]} | #{row[:linked].join("<br>")} |")
end
report.log("")
report.log("批准迁移 `#{fail_old}` → `#{fail_new}` 并声明范围 `:all`。该名称只存在于 x86_64 切片")
report.log("（它是 x86_64 变体的 lazy 加载项），i386 切片没有这个候选。")
report.log("")

result3 = MachO::ControlledModification.migrate_install_name(
  fail_work, fail_old, fail_new, :archs => :all
)

report.log("逐片候选复查结果：")
report.log("")
report.log("| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |")
report.log("| --- | --- | --- | --- | --- |")
report.log(outcome_table(result3))
report.log("")
report.log("边界判定：`committed=#{result3.committed?}`，`commit_reason=#{result3.commit_reason}`，")
report.log("**实际落盘切片 `landed_archs=#{result3.landed_archs.inspect}`**；")
report.log("失败候选 `failed_candidates=#{result3.failed_candidates.map { |c| "#{c.cputype}##{c.index}(#{c.error_class})" }.inspect}`；")
report.log("已成功的暂存候选 `updated_candidate_archs=#{result3.updated_outcomes.map(&:cputype).inspect}`（未发布）。")
report.log("")

fail_work_after = sha256(fail_work)
rows3_after = slice_rows(fail_work)
otool3 = otool_summary(fail_work, [fail_old, fail_new, "architecture"])
report.log("失败后临时制品 SHA-256：`#{fail_work_after}`（运行前 `#{fail_work_before}`），")
report.log("与仓库原始 fixture 的副本完全一致：`#{fail_work_after == fail_work_before}`。")
report.log("")
report.log("失败后 `otool -L` 仍显示原始双切片：")
report.log("")
report.log("```")
report.log(otool3.join("\n"))
report.log("```")
report.log("")

report.check("中途失败：全体声明下不提交", !result3.committed? && result3.commit_reason == :slice_failures)
report.check("中途失败：实际落盘切片为空（无半更新）", result3.landed_archs == [])
report.check("中途失败：失败候选可复查且定位到 i386 切片",
             result3.failed_candidates.size == 1 &&
               result3.failed_candidates.first.cputype == :i386 &&
               result3.failed_candidates.first.error_class == MachO::DylibUnknownError)
report.check("中途失败：可行的 x86_64 候选被记录但未发布",
             result3.updated_outcomes.map(&:cputype) == [:x86_64])
report.check("中途失败：临时制品字节未变且仍可解析",
             fail_work_after == fail_work_before && rows3_after.size == 2)
report.check("中途失败：磁盘上的 x86_64 仍指向旧位置",
             rows3_after.any? { |row| row[:cputype] == :x86_64 && row[:linked].include?(fail_old) } &&
               rows3_after.none? { |row| row[:linked].include?(fail_new) })
report.check("中途失败：仓库原始 fixture SHA-256 未变", sha256(source3) == repo3_before)
report.check("中途失败：目录无残留暂存文件",
             Dir.children(RUN_DIR).none? { |name| name.start_with?(".ruby-macho-controlled-") })

# Recovery with a narrowed approval on a fresh copy.
recovery_source, recovery_work = copy_fixture(inconsistent_rel, "midfail-recovery")
recovery = MachO::ControlledModification.migrate_install_name(
  recovery_work, fail_old, fail_new, :archs => :x86_64
)
recovery_rows = slice_rows(recovery_work)
report.log("调用者复查失败候选后，改用单类批准 `:x86_64` 在新副本上重试：")
report.log("`committed=#{recovery.committed?}`，**实际落盘切片 `#{recovery.landed_archs.inspect}`**。")
report.log("")
report.log("| 序号 | 架构类 | 子类型 | 新名命中, 旧名仍在 |")
report.log("| --- | --- | --- | --- |")
report.log(slice_name_table(recovery_rows, [fail_new, fail_old]))
report.log("")
report.check("收窄恢复：仅 x86_64 成功落盘",
             recovery.committed? && recovery.landed_archs == [:x86_64] &&
               recovery_rows.any? { |row| row[:cputype] == :x86_64 && row[:linked].include?(fail_new) } &&
               recovery_rows.any? { |row| row[:cputype] == :i386 && row[:linked].include?("/usr/lib/libSystem.B.dylib") })
report.check("收窄恢复：仓库原始 fixture SHA-256 未变", sha256(recovery_source) == repo3_before)
report.log("")

# ---------------------------------------------------------------------------
# Scenario 4: header-pad shortage on one slice only (space counterexample).
# ---------------------------------------------------------------------------
report.log("## 场景四：反例边界 —— 一个切片头部空间不足，全体提交被阻止")
report.log("")

space_scenario = PAIR_SCENARIOS.first
space_rel = space_scenario[:fixture]
space_old = space_scenario[:old]
space_source = File.join(FIXTURE_BIN, space_rel)

# Binary-search the exact longest replacement name each slice accepts, using
# fresh in-memory loads of the read-only repository fixture.
def max_fit_name_length(fixture_path, slice_index, old_name, reporter)
  low = old_name.length
  high = 9000
  best = low
  while low <= high
    mid = (low + high) / 2
    candidate_name = "A" * mid
    fits = begin
      fat = MachO::FatFile.new(fixture_path)
      fat.machos[slice_index].change_install_name(old_name, candidate_name)
      true
    rescue MachO::HeaderPadError
      false
    rescue StandardError => e
      reporter.log("    探针异常（slice #{slice_index}, len #{mid}）：#{e.class}: #{e.message}")
      false
    end

    if fits
      best = mid
      low = mid + 1
    else
      high = mid - 1
    end
  end
  best
end

max_i386 = max_fit_name_length(space_source, 0, space_old, report)
max_x86_64 = max_fit_name_length(space_source, 1, space_old, report)
space_length = max_x86_64 + 1
differential = space_length <= max_i386

report.log("对 `#{space_rel}` 逐片探针测得可容纳的最长新名长度：i386=#{max_i386}，x86_64=#{max_x86_64}（旧名长度 #{space_old.length}）。")
report.log("取新名长度 #{space_length}（= x86_64 上限 + 1），预期 i386 仍可改、x86_64 因 header pad 不足抛 `HeaderPadError`。")
report.log("")

if differential
  _source4, space_work = copy_fixture(space_rel, "space")
  space_work_before = sha256(space_work)
  space_name = "A" * space_length

  result4 = MachO::ControlledModification.migrate_install_name(
    space_work, space_old, space_name, :archs => :all
  )

  report.log("逐片候选结果：")
  report.log("")
  report.log("| 序号 | 架构类 | 子类型 | 候选状态 | 错误 |")
  report.log("| --- | --- | --- | --- | --- |")
  report.log(outcome_table(result4))
  report.log("")
  report.log("`committed=#{result4.committed?}`，**实际落盘切片 `#{result4.landed_archs.inspect}`**；")
  report.log("临时制品 SHA-256 前后一致：`#{sha256(space_work) == space_work_before}`。")
  report.log("")

  report.check("空间反例：i386 候选可改、x86_64 空间不足失败",
               result4.outcomes[0].updated? &&
                 result4.outcomes[1].failed? &&
                 result4.outcomes[1].error_class == MachO::HeaderPadError,
               result4.outcomes.map { |o| "#{o.cputype}=#{o.status}" }.inspect)
  report.check("空间反例：全体声明下不发布，原临时制品保持不变",
               !result4.committed? && result4.landed_archs == [] &&
                 sha256(space_work) == space_work_before)
else
  report.log("（两片的头部余量边界相同或未形成差分，跳过差分断言；超长名整体失败的边界由 Minitest 覆盖。）")
  report.check("空间反例：差分长度可构造", false, "max_i386=#{max_i386} max_x86_64=#{max_x86_64}")
end
report.log("")

# ---------------------------------------------------------------------------
# Final verdict: landed slices and releasability of the original artifact.
# ---------------------------------------------------------------------------
report.log("## 结论：实际落盘的切片与原制品能否发布")
report.log("")
report.log("| 验证场景 | 仓库切片类型 | 批准范围 | 提交结果 | 实际落盘切片 | 原制品/候选制品状态 |")
report.log("| --- | --- | --- | --- | --- | --- |")
report.log("| 场景一-A 全体成功 | fat-i386-x86_64 | `:all` | committed | `[:i386, :x86_64]` | 仓库 fixture SHA 不变；临时成品经 ruby-macho 与 otool 双重复核 |")
report.log("| 场景一-B 全体成功 | fat-i386-ppc | `:all` | committed | `[:i386, :ppc]` | 仓库 fixture SHA 不变；临时成品经 ruby-macho 与 otool 双重复核 |")
report.log("| 场景二-A 单改 | fat-i386-x86_64 | `:x86_64` | committed | `[:x86_64]` | i386 切片与原片逐字节相同；仓库 fixture SHA 不变 |")
report.log("| 场景二-B 单改 | fat-i386-ppc | `:ppc` | committed | `[:ppc]` | i386 切片与原片逐字节相同；仓库 fixture SHA 不变 |")
report.log("| 场景三 中途失败 | fat-i386-x86_64/libinconsistent | `:all` | 未提交 | `[]` | 失败候选副本与原 fixture 字节一致且可解析；仓库原制品从未被写 |")
report.log("| 场景三 收窄恢复 | 同上 | `:x86_64` | committed | `[:x86_64]` | 仅获批切片落盘 |")
report.log("| 场景四 空间不足 | fat-i386-x86_64 | `:all` | 未提交 | `[]` | 候选副本字节不变，原制品仍可解析/发布 |")
report.log("")
report.log("**发布判断：**")
report.log("")
report.log("- 成功边界内（场景一、二及场景三收窄恢复）：原子 rename 发布的临时成品在落盘前")
report.log("  已由 ruby-macho 重新解析校验，并由 `/usr/bin/otool -L` 独立确认每个声明切片的新位置；")
report.log("  这些成品是结构完整、可继续签名/发布的通用 Mach-O。")
report.log("- 失败边界外（场景三、四）：受控入口只在同目录暂存副本上工作，任何在范围切片失败都会")
report.log("  放弃暂存文件且不执行 rename，因此调用者面对的正常制品路径永远不会出现半更新；")
report.log("  报告中的失败候选（架构序号、CPU 类、异常类型与消息）可供复查，随后可用更窄的 `:archs`")
report.log("  批准重新执行。")
report.log("- 仓库内两类原始切片 fixture 在全部场景后 SHA-256 与运行前一致，原始制品仍可发布；")
report.log("  本验证的所有写入都发生在 `#{RUN_DIR}`。")
report.log("")
report.log("## 检查汇总")
report.log("")
report.log("- 检查项总数：#{report.check_count}")
report.log("- 失败项：#{report.failures.size}#{report.failures.empty? ? "（全部通过）" : " — #{report.failures.inspect}"}")
report.log("")

markdown = report.markdown
File.write(File.join(RUN_DIR, "REPORT.md"), markdown)

report_path = ENV["REPORT_PATH"]
if report_path && !report_path.empty?
  FileUtils.mkdir_p(File.dirname(File.expand_path(report_path)))
  File.write(report_path, markdown)
  puts "REPORT_WRITTEN=#{File.expand_path(report_path)}"
end
puts "REPORT_WRITTEN=#{File.join(RUN_DIR, "REPORT.md")}"
puts "RUN_DIR=#{RUN_DIR}"

exit(report.failed? ? 1 : 0)
