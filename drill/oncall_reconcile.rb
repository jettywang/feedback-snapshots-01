#!/usr/bin/env ruby
# frozen_string_literal: true

# 值班员入口（阶段二）：读回目录与保全回执 → 按原存储键重试一次 → 核对并定稿工单。
# 从仓库根目录运行：
#   .feedback/bundle-env exec ruby drill/oncall_reconcile.rb

require_relative "lib/drill"

base_dir = File.expand_path(__dir__)
session = Drill::Session.resume(base_dir)
verification = session.run_oncall!

puts "== 值班员核对完成：#{Drill::ACTOR_ONCALL} =="
puts "读回报告   : #{File.join(base_dir, "reports", "directory-readback.json")}"
puts "保全核验   : #{File.join(base_dir, "reports", "hold-receipt-verification.json")}"
puts "重试核对   : #{File.join(base_dir, "reports", "retry-verification.json")}"
puts "定稿工单   : #{File.join(base_dir, "reports", "work-order.md")}"
puts
puts "已经完成的项：#{verification["which_item_already_completed"]}"
puts
verification["items"].each do |item|
  puts "  [#{item["completed"]}] #{item["item"]} :: #{item["state"]}"
end
