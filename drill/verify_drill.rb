#!/usr/bin/env ruby
# frozen_string_literal: true

# 独立验收探针：在隔离临时目录中完整跑两种“删除请求暂未确认”语义，
# 断言顺序、同名异键、delete_raw 源清理、保全对象完好、原键重试与幂等核对，
# 并检查随仓库交付的 drill/reports 工单产物。
# 退出码 0 表示全部检查通过。
#
#   .feedback/bundle-env exec ruby drill/verify_drill.rb

require_relative "lib/drill"

canonical_reports = File.join(File.expand_path(__dir__), "reports")
receipt = Drill::Verifier.run!(canonical_reports)

receipt_path = File.join(canonical_reports, "acceptance-receipt.json")
File.write(receipt_path, JSON.pretty_generate(receipt) + "\n")

puts "== 演练验收探针 =="
puts "检查：#{receipt["checks_passed"]}/#{receipt["checks_total"]} 通过；overall_pass=#{receipt["overall_pass"]}"
receipt["checks"].each do |check|
  puts format("  [%s] %s — %s", check["passed"] ? "PASS" : "FAIL", check["id"], check["detail"])
end
puts
puts "回执已写入：#{receipt_path}"

exit(receipt["overall_pass"] ? 0 : 1)
