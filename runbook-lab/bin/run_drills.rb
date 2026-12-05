#!/usr/bin/env ruby
# frozen_string_literal: true

require_relative "../lib/report"
require_relative "../lib/drills"

output_root = File.expand_path("../output", __dir__)
results = PoolLab::Drills.run_all(output_root: output_root)

puts "=" * 72
puts "双池循环等待内存演练 — #{results.size} 个场景"
puts "=" * 72
results.each do |id, result|
  passed = result[:passed]
  puts format("%s  %-5s %s (%d/%d checks)", passed ? "PASS" : "FAIL", id,
              result[:title], result[:summary][:checks_passed], result[:summary][:checks_total])
  result[:checks].each do |check|
    next if check[:ok]
    puts "      ✗ #{check[:name]}"
    puts "        expected: #{PoolLab::Report.cell(check[:expected])}"
    puts "        actual  : #{PoolLab::Report.cell(check[:actual])}"
  end
end
puts "-" * 72
puts "JSONL 台账 : #{File.join(output_root, "traces")}"
puts "决定 JSON  : #{File.join(output_root, "decisions")}"
puts "中文报告   : #{File.join(output_root, "演练报告.md")}"

failed = results.values.reject { |result| result[:passed] }
exit(failed.empty? ? 0 : 1)
