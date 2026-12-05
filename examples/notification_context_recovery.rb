# -*- coding: utf-8 -*-
# 验收证据脚本（FB-20261205-WORK-58510）：
# 后台复用一个 Mustache 实例渲染多封通知；第一封在第二个工单的内层渲染遇到
# 正常资料中断（受控错误），调用者保留最初错误并继续外层；随后渲染下一封，
# 以真实 Context 栈观察、push/pop 事件时间线和渲染文本为据完成验收。
#
# 运行（仓库根目录，使用任务固定的 bundle）：
#   .feedback/bundle-env exec ruby -Ilib examples/notification_context_recovery.rb
# 或直接：
#   ruby -Ilib examples/notification_context_recovery.rb

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'mustache'
require 'mustache/version'

module RecoveryEvidence
  class Interruption < StandardError
    attr_reader :ticket_id, :source_name
    def initialize(ticket_id, source_name, detail)
      @ticket_id = ticket_id
      @source_name = source_name
      super("正常资料中断（受控错误）[#{source_name}] 工单#{ticket_id}: #{detail}")
    end
  end

  # 资料源本地替身：T-002 按脚本中断，其余工单正常返回资料标题。
  class MaterialFeed
    attr_reader :calls, :raise_snapshot
    def initialize
      @calls = []
      @raise_snapshot = nil
      @on_interrupt = nil
    end
    def on_interrupt(&block) = @on_interrupt = block
    def material_title(ticket_id)
      @calls << ticket_id
      if ticket_id == 'T-002'
        @raise_snapshot = @on_interrupt&.call(ticket_id)
        raise Interruption.new('T-002', 'material-feed-double',
                              '资料源返回中断，资料包缺失（本地替身）')
      end
      "《#{ticket_id} 验收资料包》"
    end
  end

  class TicketMaterial
    attr_reader :ticket_id
    def initialize(ticket_id, feed)
      @ticket_id = ticket_id
      @feed = feed
    end
    def material_title = @feed.material_title(@ticket_id)
  end

  # 跨多封通知复用的唯一一个 Mustache 实例；共用批准配置在栈底实例帧上。
  class Renderer < Mustache
    def brand = '反馈管家通知中心'
    def support_email = 'notify@feedback.example'
    def stack_path = Scenario.labels(context).join(' > ')
  end

  module Scenario
    OUTER = <<~TPL
      【{{brand}}】{{notification_title}}（通知号 {{notification_id}}）
      {{#tickets}}
      - 工单 {{ticket_id}}｜{{summary}}
        {{#materials}}资料行：{{material_title}}{{/materials}}
      {{/tickets}}
      共用客服：{{support_email}}
    TPL

    PROBE = OUTER + "栈探针：{{stack_path}}\n"

    module_function

    def frame_label(frame)
      case frame
      when Mustache then "mustache:#{frame.class.name}"
      when Hash then "hash[#{frame.keys.map(&:to_s).sort.join(',')}]"
      when TicketMaterial then "material:#{frame.ticket_id}"
      else frame.class.name
      end
    end

    def labels(context)
      context.instance_variable_get(:@stack).map { |f| frame_label(f) }
    end
  end

  class CheckReport
    attr_reader :failures
    def initialize
      @failures = []
      @count = 0
    end

    def check(name, condition, detail = nil)
      @count += 1
      if condition
        puts "  PASS  #{name}"
      else
        @failures << name
        puts "  FAIL  #{name}#{detail ? "  => #{detail}" : ''}"
      end
    end

    def summary
      puts "\n[验收检查] #{@count - @failures.size}/#{@count} 通过"
      if @failures.empty?
        puts '结果：ALL CHECKS PASSED —— 失败分支数据已退出，外层值可继续，下一封上下文干净。'
        true
      else
        puts "结果：FAILED —— #{@failures.join('；')}"
        false
      end
    end
  end
end

include RecoveryEvidence

report = RecoveryEvidence::CheckReport.new

def section(title)
  puts "\n#{'=' * 72}"
  puts title
  puts '=' * 72
end

def print_stack(tag, renderer)
  labels = RecoveryEvidence::Scenario.labels(renderer.context)
  puts "  [STACK #{tag}] depth=#{labels.size}: #{labels.join(' > ')}"
  labels
end

# 在共享 Context 上安装 push/pop 监测（只观测，不改变行为），记录事件时间线。
feed = RecoveryEvidence::MaterialFeed.new
renderer = RecoveryEvidence::Renderer.new
renderer.template = RecoveryEvidence::Scenario::OUTER
context = renderer.context
events = []
context.define_singleton_method(:push) do |frame|
  result = super(frame)
  events << { op: 'PUSH', frame: RecoveryEvidence::Scenario.frame_label(frame),
              depth: @stack.size }
  result
end
context.define_singleton_method(:pop) do
  removed = @stack.first
  result = super()
  events << { op: 'POP ', frame: RecoveryEvidence::Scenario.frame_label(removed),
              depth: @stack.size }
  result
end
feed.on_interrupt { RecoveryEvidence::Scenario.labels(context) }

def ticket(id, materials: nil, summary: nil)
  { ticket_id: id,
    summary: summary || "工单#{id}的处理摘要",
    materials: materials || { material_title: "《#{id} 验收资料包》" } }
end

first_context = {
  notification_id: 'N-0001',
  notification_title: '第一封：工单进度通知',
  tickets: [
    ticket('T-001', materials: RecoveryEvidence::TicketMaterial.new('T-001', feed)),
    ticket('T-002', materials: RecoveryEvidence::TicketMaterial.new('T-002', feed))
  ]
}
recovered_context = {
  notification_id: 'N-0001',
  notification_title: '第一封：工单进度通知（外层已恢复）',
  tickets: [
    ticket('T-001'),
    ticket('T-002', summary: '工单T-002的处理摘要（资料中断，已登记恢复）',
          materials: { material_title: '资料暂时中断，恢复后补发' })
  ]
}
second_context = {
  notification_id: 'N-0002',
  notification_title: '第二封：账户安全提醒',
  tickets: [
    ticket('T-003', materials: RecoveryEvidence::TicketMaterial.new('T-003', feed)),
    ticket('T-004', materials: RecoveryEvidence::TicketMaterial.new('T-004', feed))
  ]
}

section('0. 环境')
puts "  ruby      : #{RUBY_VERSION} (#{RUBY_PLATFORM})"
puts "  mustache  : #{Mustache::VERSION} @ #{Mustache::Template.instance_method(:render).source_location&.first || 'lib/mustache/template.rb'}"
puts "  复用实例  : #{renderer.class.name}（同一 @context / 同一已编译模板跨调用复用）"
puts "  本地替身  : #{RecoveryEvidence::MaterialFeed.name}（T-002 注入正常资料中断）"

section('1. 初始 Context 栈（复用前）')
print_stack('initial', renderer)

section('2. 第一封 N-0001 首次渲染：处理到第二个工单 T-002 的内层渲染')
mark = events.size
original_error = nil
original_error_id = nil
first_text = nil
begin
  first_text = renderer.render(first_context)
  puts '  （首次渲染未抛错，与预期不符）'
rescue RecoveryEvidence::Interruption => e
  original_error = e
  original_error_id = e.object_id
  puts '  --- 实际抛出的最初错误（调用者保留同一对象，不包装、不替换）---'
  puts "  class     : #{e.class} (#{e.class.name})"
  puts "  object_id : #{e.object_id}"
  puts "  ticket    : #{e.ticket_id} / source=#{e.source_name}"
  puts "  message   : #{e.message}"
  puts '  backtrace :'
  e.backtrace.first(12).each { |line| puts "    #{line}" }
end
puts "  替身资料调用顺序: #{feed.calls.inspect}"
puts '  --- 受控错误抛出瞬间的真实栈（替身快照，栈顶在前）---'
feed.raise_snapshot.each_with_index { |label, i| puts "    #{i + 1}) #{label}" }
puts '  --- 调用者边界 rescue 之后的栈 ---'
labels_after_rescue = print_stack('after-rescue', renderer)
puts '  --- 本阶段 push/pop 栈事件时间线 ---'
events[mark..].each { |ev| puts "    #{ev[:op]} depth=#{ev[:depth]}  #{ev[:frame]}" }
phase1 = events[mark..]

report.check('第一封在 T-002 内层抛出受控错误',
             original_error.is_a?(RecoveryEvidence::Interruption) && original_error.ticket_id == 'T-002')
report.check('错误真实经过 Mustache 栈查找链路',
             original_error.backtrace.any? { |l| l.include?('RecoveryEvidence::MaterialFeed#material_title') } &&
             original_error.backtrace.any? { |l| l.include?('mustache/context.rb') })
report.check('抛错瞬间栈包含内层资料帧/失败工单帧/外层/复用实例',
             feed.raise_snapshot == [
               'material:T-002',
               'hash[materials,summary,ticket_id]',
               'hash[notification_id,notification_title,tickets]',
               'mustache:RecoveryEvidence::Renderer'
             ], feed.raise_snapshot.inspect)
report.check('rescue 后失败分支数据已退出，栈只剩复用实例帧',
             labels_after_rescue == ['mustache:RecoveryEvidence::Renderer'],
             labels_after_rescue.inspect)
report.check('rescue 后通过上下文查找取不到失败工单字段',
             renderer.context[:ticket_id].nil? && renderer.context[:materials].nil?)
report.check('失败阶段 push/pop 完全配对（ensure 释放生效）',
             phase1.count { |e| e[:op] == 'PUSH' } == phase1.count { |e| e[:op] == 'POP ' } &&
             phase1.count { |e| e[:op] == 'PUSH' } == 5,
             "push=#{phase1.count { |e| e[:op] == 'PUSH' }} pop=#{phase1.count { |e| e[:op] == 'POP ' }}")

section('3. 调用者决定继续外层：第一封外层恢复后的普通消息（实际渲染文本）')
mark = events.size
recovered_text = renderer.render(recovered_context)
puts '  <<< 渲染输出开始'
puts recovered_text.each_line.map { |line| "  | #{line.chomp}" }.join("\n")
puts '  >>> 渲染输出结束'
labels_after_recovered = print_stack('after-recovered', renderer)
phase2 = events[mark..]

report.check('外层已有共用值（品牌/客服邮箱）仍正常渲染',
             recovered_text.include?('【反馈管家通知中心】') &&
             recovered_text.include?('notify@feedback.example'))
report.check('外层恢复消息保留第一封身份与 T-001 正常资料',
             recovered_text.include?('第一封：工单进度通知（外层已恢复）') &&
             recovered_text.include?('N-0001') &&
             recovered_text.include?('T-001') &&
             recovered_text.include?('《T-001 验收资料包》'))
report.check('失败工单以安全降级文案续跑外层',
             recovered_text.include?('资料中断，已登记恢复') &&
             recovered_text.include?('资料暂时中断，恢复后补发'))
report.check('普通消息未泄漏受控异常类型/原始异常文案',
             !recovered_text.include?('RecoveryEvidence::Interruption') &&
             !recovered_text.include?('正常资料中断（受控错误）['))
report.check('外层恢复渲染后栈平衡',
             labels_after_recovered == ['mustache:RecoveryEvidence::Renderer'])
report.check('恢复阶段 push/pop 配对',
             phase2.count { |e| e[:op] == 'PUSH' } == phase2.count { |e| e[:op] == 'POP ' })

section('4. 下一封通知 N-0002：同一 Mustache 实例的完整正常渲染')
mark = events.size
next_text = renderer.render(second_context)
puts '  <<< 渲染输出开始'
puts next_text.each_line.map { |line| "  | #{line.chomp}" }.join("\n")
puts '  >>> 渲染输出结束'
labels_after_next = print_stack('after-next', renderer)
phase3 = events[mark..]

probe_text = renderer.render(RecoveryEvidence::Scenario::PROBE, second_context)
probe_line = probe_text.lines.find { |line| line.include?('栈探针') }.strip
puts '  --- 下一封渲染期的栈探针文本（{{stack_path}} 实际渲染结果，转义后）---'
puts "  | #{probe_line}"
labels_after_probe = print_stack('after-probe', renderer)

report.check('下一封只渲染自身工单 T-003/T-004 与共用配置',
             next_text.include?('第二封：账户安全提醒') && next_text.include?('N-0002') &&
             next_text.include?('T-003') && next_text.include?('T-004') &&
             next_text.include?('《T-003 验收资料包》') && next_text.include?('《T-004 验收资料包》') &&
             next_text.include?('【反馈管家通知中心】'))
report.check('下一封文本不含第一封/失败分支任何数据',
             !next_text.include?('T-001') && !next_text.include?('T-002') &&
             !next_text.include?('资料中断') && !next_text.include?('material-feed-double'))
report.check('下一封渲染后栈只剩复用实例帧',
             labels_after_next == ['mustache:RecoveryEvidence::Renderer'])
report.check('栈探针证明下一封渲染期查找栈无失败残留帧',
             probe_line.include?('hash[notification_id,notification_title,tickets]') &&
             probe_line.include?('mustache:RecoveryEvidence::Renderer') &&
             !probe_line.include?('T-002') && !probe_line.include?('N-0001') &&
             !probe_line.include?('material:T-002'))
report.check('探针渲染后栈仍平衡',
             labels_after_probe == ['mustache:RecoveryEvidence::Renderer'])
report.check('下一封阶段 push/pop 配对',
             phase3.count { |e| e[:op] == 'PUSH' } == phase3.count { |e| e[:op] == 'POP ' })

section('5. 对照：一次完整正常通知（N-0099，逐字文本契约）')
normal_renderer = RecoveryEvidence::Renderer.new
normal_renderer.template = RecoveryEvidence::Scenario::OUTER
normal_text = normal_renderer.render(
  notification_id: 'N-0099',
  notification_title: '完整正常通知对照',
  tickets: [ticket('T-001'), ticket('T-002')]
)
puts '  <<< 渲染输出开始'
puts normal_text.each_line.map { |line| "  | #{line.chomp}" }.join("\n")
puts '  >>> 渲染输出结束'
expected_normal = <<~EXPECTED
  【反馈管家通知中心】完整正常通知对照（通知号 N-0099）
  - 工单 T-001｜工单T-001的处理摘要
    资料行：《T-001 验收资料包》
  - 工单 T-002｜工单T-002的处理摘要
    资料行：《T-002 验收资料包》
  共用客服：notify@feedback.example
EXPECTED
report.check('完整正常通知与期望文本逐字一致', normal_text == expected_normal,
             "got=#{normal_text.inspect}")

section('6. 最初错误留存复核')
report.check('最初错误对象在全程结束后仍是同一对象且未被包装/覆盖',
             original_error.is_a?(RecoveryEvidence::Interruption) &&
             original_error.object_id == original_error_id &&
             original_error.class == RecoveryEvidence::Interruption &&
             original_error.ticket_id == 'T-002' &&
             original_error.backtrace.length >= 3 &&
             original_error.backtrace.any? { |l| l.include?('notification_context_recovery.rb') } &&
             original_error.message.include?('资料源返回中断'))

ok = report.summary
exit(ok ? 0 : 1)
