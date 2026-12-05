# coding: utf-8
#
# Layer-bound publication declaration for notification templates.
#
# Scenario (FB-20261205-WORK-58508):
#   One notification template walks three work-order records:
#     T-101 has its own summary,
#     T-102 has an explicitly empty summary (""),
#     T-103 has no summary at all.
#   The enclosing/parent layer carries a duty-only note (值班说明) that must
#   never reach an outbound (外发) render, plus an approved shared field.
#   After the loop the template accesses the nested `duty_footer` partial once.
#
# Run:
#   ruby examples/notification_publication.rb            # full drill + report
#   ruby examples/notification_publication.rb check      # assert acceptance
#   ruby examples/notification_publication.rb report     # source trace only
#
# No external dependencies beyond Mustache itself.
$LOAD_PATH.unshift File.dirname(__FILE__) + '/../lib'
require 'mustache'

TEMPLATE = <<~TPL
  通知：{{service_name}}
  {{#tickets}}工单 {{id}}｜摘要=[{{summary}}]｜组合=[{{route.owner}}]｜升级=[{{escalation.note}}]
  {{/tickets}}
  {{>duty_footer}}
TPL

FOOTER_TEMPLATE = '嵌套视图：值班说明=[{{duty_note}}]｜获准父字段=[{{service_name}}]'

# A notification view whose nested footer is an inline partial (the "nested
# view" that performs the one extra parent-layer access in the acceptance).
class NotificationView < Mustache
  def partial(name)
    return FOOTER_TEMPLATE if name.to_s == 'duty_footer'
    super
  end
end

def build_data
  tickets = [
    Mustache::ContextLayer.new(
      { id: 'T-101', summary: '打印机离线，已重启', route: { owner: '张三' } },
      label: :ticket
    ),
    Mustache::ContextLayer.new(
      { id: 'T-102', summary: '', route: { owner: '李四' } },
      label: :ticket
    ),
    Mustache::ContextLayer.new(
      { id: 'T-103', route: { team: '外协组' } },
      label: :ticket
    ),
  ]

  {
    service_name: '工单通知平台',          # approved parent/shared field
    duty_note: '值班说明：夜间只接 P1，禁止外发', # parent-only, duty use only
    summary: '父层兜底摘要（值班口径）',     # parent value behind a missing child
    escalation: { note: '父层升级口径：联系值班经理' },
    tickets: tickets
  }
end

# The integration's declaration for the outbound channel:
# only labeled ticket-record layers may publish their fields; the parent
# `service_name` segment is explicitly approved; `duty_note` is denied.
def external_policy
  Mustache::PublicationPolicy.external(
    name: 'notification-outbound',
    allowed_layers: [:ticket],
    allowed_segments: [:service_name],
    denied_segments: [:duty_note]
  )
end

def internal_policy
  Mustache::PublicationPolicy.internal(name: 'intranet-preview')
end

def render_notification(policy)
  view = NotificationView.new
  view.template = TEMPLATE
  view.publication_policy = policy
  [view, view.render(build_data)]
end

def ticket_line(output, ticket_id)
  output.each_line.find { |line| line.include?("工单 #{ticket_id}") }
end

def print_report(policy)
  puts '=' * 78
  puts "来源解释（policy=#{policy.name || policy.channel}, channel=#{policy.channel}）"
  puts '=' * 78
  policy.trace.events.each { |event| puts event.explain }
  puts '-' * 78
  puts "共 #{policy.trace.events.size} 次字段命中；" \
       "ALLOWED=#{policy.trace.events.count { |e| e.decision.allowed? }} " \
       "DENIED=#{policy.trace.events.count { |e| e.decision.denied? }} " \
       "MISS=#{policy.trace.events.count { |e| e.decision.miss? }}"
end

def run_drill
  puts '#' * 78
  puts '# 外发渲染（声明 publication_policy: external）'
  puts '#' * 78
  ext_policy = external_policy
  _view, external = render_notification(ext_policy)
  puts external
  print_report(ext_policy)

  puts
  puts '#' * 78
  puts '# 内网渲染（internal，保留父层回落与获准父层数据）'
  puts '#' * 78
  int_policy = internal_policy
  _view, internal = render_notification(int_policy)
  puts internal
  print_report(int_policy)

  [ext_policy, external, int_policy, internal]
end

# Acceptance checks mirroring the task's verification scenario.
def run_check
  failures = []
  checks_run = 0
  check = lambda do |condition, message|
    checks_run += 1
    if condition
      puts "  PASS  #{message}"
    else
      puts "  FAIL  #{message}"
      failures << message
    end
  end

  ext_policy, external, int_policy, internal = run_drill

  puts
  puts '=' * 78
  puts 'ACCEPTANCE CHECKS'
  puts '=' * 78

  line1 = ticket_line(external, 'T-101')
  line2 = ticket_line(external, 'T-102')
  line3 = ticket_line(external, 'T-103')

  check.call(line1&.include?('摘要=[打印机离线，已重启]'), 'T-101 公布自己的摘要（实际命中 ticket 层）')
  check.call(line1&.include?('组合=[张三]'), 'T-101 组合字段后段来自工单内 route 对象')
  check.call(line2&.include?('摘要=[]'), 'T-102 显式空摘要保持为空，不回落到父层')
  check.call(line3&.include?('摘要=[]'), 'T-103 未填摘要时受限出口保持空语义')
  check.call(!line3&.include?('父层兜底摘要'), 'T-103 不输出仅父层有的摘要值')
  check.call(line3&.include?('组合=[]'), 'T-103 组合字段后段缺失按段记为 miss')
  check.call(external.include?('嵌套视图：值班说明=[]'), '嵌套视图中仅父层有的值班说明在外发时不公布')
  check.call(external.include?('获准父字段=[工单通知平台]'), '显式获准的父层字段在外发仍可公布')
  check.call(!external.include?('值班说明：夜间只接 P1'), '外发成品不含值班机密原文')
  check.call(!external.include?('父层升级口径'), '外发成品不含未获准的父层组合值')

  empty_event = ext_policy.trace.for_path([:summary]).find { |e| e.resolution.value == '' }
  check.call(!!empty_event && empty_event.decision.allowed? && empty_event.resolution.layer_label == :ticket,
             '显式空值的实际来源被记录为 ticket 层且获准')
  denied_duty = ext_policy.trace.for_path([:duty_note]).first
  check.call(!!denied_duty && denied_duty.decision.denied?, 'duty_note 溯源到父层 Hash 并被拒绝公布')
  denied_parent_summary = ext_policy.trace.for_path([:summary]).find { |e| e.decision.denied? }
  check.call(!!denied_parent_summary && denied_parent_summary.resolution.value == '父层兜底摘要（值班口径）',
             'T-103 的摘要来源解释为父层命中且被拒绝')

  check.call(internal.include?('值班说明=[值班说明：夜间只接 P1，禁止外发]'), '内网渲染仍可读父层值班说明')
  check.call(ticket_line(internal, 'T-103')&.include?('摘要=[父层兜底摘要（值班口径）]'),
             '内网渲染对未填摘要继续父层回落')
  check.call(internal.include?('获准父字段=[工单通知平台]'), '内网渲染保留获准父层数据')
  check.call(int_policy.trace.events.none? { |e| e.decision.denied? }, '内网策略下没有拒绝事件')

  puts
  if failures.empty?
    puts "CHECK OK: all #{checks_run} acceptance assertions passed."
    true
  else
    puts "CHECK FAILED: #{failures.size} of #{checks_run} failed: #{failures.map(&:to_s).join('; ')}"
    false
  end
end

command = ARGV[0] || 'drill'
case command
when 'check'
  exit(run_check ? 0 : 1)
when 'report'
  policy = external_policy
  _view, output = render_notification(policy)
  puts output
  print_report(policy)
else
  run_drill
end
