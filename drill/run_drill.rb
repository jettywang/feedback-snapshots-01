#!/usr/bin/env ruby
# frozen_string_literal: true

# 演练入口（阶段一：编排器）。
# 从仓库根目录运行：
#   .feedback/bundle-env exec ruby drill/run_drill.rb
# 可选环境变量 DRILL_PENDING_MODE=ack_loss|deferred（默认 ack_loss）。

require_relative "lib/drill"

base_dir = File.expand_path(__dir__)
mode = (ENV["DRILL_PENDING_MODE"] || "ack_loss").to_sym

puts "== 附件清理保全演练 #{Drill::WORK_ORDER_ID} =="
puts "Ruby #{RUBY_VERSION} / Shrine #{Shrine::VERSION::STRING} / pending_mode=#{mode}"

session = Drill::Session.start(base_dir: base_dir, mode: mode)
session.run_prepare!

handoff = session.handoff
puts
puts "阶段一完成，工单已进入交接状态：#{session.ledger.status}"
puts "  工单（Markdown）: #{File.join(base_dir, "reports", "work-order.md")}"
puts "  工单（JSON）   : #{File.join(base_dir, "reports", "work-order.json")}"
puts "  删除请求明细   : #{File.join(base_dir, "reports", "deletion-requests.json")}"
puts "  保全回执       : #{File.join(base_dir, "reports", "hold-receipt.json")}"
puts "  交接文件       : #{File.join(base_dir, "reports", "handoff.json")}"
puts
puts "关键对象："
handoff["objects"].each do |role, object|
  puts "  - #{role}: display=#{object["display_name"]} storage=#{object["storage"]} key=#{object["key"]}"
  puts "      path=#{object["path"] || object["source_path"]}"
end
puts
puts "下一步交由值班员："
puts "  #{handoff["next_command"]}"
