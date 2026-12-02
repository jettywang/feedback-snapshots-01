#!/usr/bin/env ruby
# frozen_string_literal: true

# 迁移诊断入口：
#   .feedback/bundle-env exec ruby migration_diagnostic/diagnose.rb
#
# 运行同一内存 Rack 栈上的主时间线（T01-T11）与静态排列实验（P/G/S），
# 打印控制台摘要，并生成：
#   migration_diagnostic/MIGRATION_DIAGNOSIS.md
#   migration_diagnostic/out/diagnostic-report.json
# 所有判据与预期一致时退出码 0，否则 1（可作为迁移门禁）。

require_relative 'diagnostic'
require_relative 'report'

diagnostic = MigrationDiagnostic::Diagnostic.new.run
report = diagnostic.report

puts MigrationDiagnostic::Report.console(report)
paths = MigrationDiagnostic::Report.write_files(report)

puts
puts "Markdown 报告: #{paths[:markdown]}"
puts "JSON 证据:    #{paths[:json]}"

exit(report[:expectations_met] ? 0 : 1)
