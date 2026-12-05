# -*- coding: utf-8 -*-
require_relative 'helper'

# 验收场景 FB-20261205-WORK-58510（嵌套渲染异常后恢复调用者的上下文）：
# 后台通知进程只复用一个 Mustache 实例渲染多封通知。第一封通知遍历工单，
# 第二个工单的内层资料渲染由“本地替身”抛出正常的资料中断（受控错误）；
# 调用者在边界保留最初错误并决定继续外层，先核查外层恢复后的普通消息，
# 再用同一实例渲染下一封通知，以真实 Context 栈观察和渲染文本为据验收。

# 受控错误：工单资料源按脚本发生的“正常资料中断”，不是 Mustache 本身的故障。
class NotificationRecoveryInterruption < StandardError
  attr_reader :ticket_id, :source_name

  def initialize(ticket_id, source_name, detail)
    @ticket_id = ticket_id
    @source_name = source_name
    super("正常资料中断（受控错误）[#{source_name}] 工单#{ticket_id}: #{detail}")
  end
end

# 本地替身（double）：模拟工单资料源。T-002 稳定中断，其余工单返回资料标题。
class NotificationMaterialFeed
  attr_reader :calls, :raise_snapshot

  def initialize
    @calls = []
    @raise_snapshot = nil
    @on_interrupt = nil
  end

  def on_interrupt(&block)
    @on_interrupt = block
  end

  def material_title(ticket_id)
    @calls << ticket_id
    if ticket_id == 'T-002'
      @raise_snapshot = @on_interrupt&.call(ticket_id)
      raise NotificationRecoveryInterruption.new(
        'T-002', 'material-feed-double', '资料源返回中断，资料包缺失（本地替身）'
      )
    end

    "《#{ticket_id} 验收资料包》"
  end
end

# 工单内层资料对象：模板以 {{#materials}}{{material_title}}{{/materials}}
# 进入内层渲染，资料中断从这里经 Mustache 的 Context#find 原样抛出。
class NotificationTicketMaterial
  attr_reader :ticket_id

  def initialize(ticket_id, feed)
    @ticket_id = ticket_id
    @feed = feed
  end

  def material_title
    @feed.material_title(@ticket_id)
  end
end

# 被后台复用的唯一一个 Mustache 实例。共用批准配置（品牌、客服邮箱）作为
# 实例方法挂在 Context 栈底的 Mustache 帧上；每封通知各自的外层正常上下文
# 通过 render(template, outer_hash) 压入栈顶。
class NotificationRecoveryRenderer < Mustache
  def brand
    '反馈管家通知中心'
  end

  def support_email
    'notify@feedback.example'
  end

  # {{stack_path}} 探针标签：把渲染瞬间的真实查找栈拼成文本，
  # 作为“下一封实际看到的上下文”的渲染期证据。
  def stack_path
    NotificationRecoveryScenario.stack_labels(context).join(' > ')
  end
end

module NotificationRecoveryScenario
  OUTER_TEMPLATE = <<~MUSTACHE
    【{{brand}}】{{notification_title}}（通知号 {{notification_id}}）
    {{#tickets}}
    - 工单 {{ticket_id}}｜{{summary}}
      {{#materials}}资料行：{{material_title}}{{/materials}}
    {{/tickets}}
    共用客服：{{support_email}}
  MUSTACHE

  PROBE_TEMPLATE = OUTER_TEMPLATE + "栈探针：{{stack_path}}\n"

  module_function

  def frame_label(frame)
    case frame
    when Mustache
      "mustache:#{frame.class.name}"
    when Hash
      "hash[#{frame.keys.map(&:to_s).sort.join(',')}]"
    when NotificationTicketMaterial
      "material:#{frame.ticket_id}"
    else
      frame.class.name
    end
  end

  def stack_labels(context)
    context.instance_variable_get(:@stack).map { |frame| frame_label(frame) }
  end
end

class NotificationContextRecoveryTest < Minitest::Test
  def setup
    @feed = NotificationMaterialFeed.new
    @renderer = NotificationRecoveryRenderer.new
    @renderer.template = NotificationRecoveryScenario::OUTER_TEMPLATE
    @original_error = nil
    # 在受控错误抛出的瞬间快照真实栈（入栈后的最深内层帧仍在栈上）。
    @feed.on_interrupt { current_stack_labels }
  end

  def current_stack_labels
    NotificationRecoveryScenario.stack_labels(@renderer.context)
  end

  def first_notification_context
    {
      notification_id: 'N-0001',
      notification_title: '第一封：工单进度通知',
      tickets: [
        ticket_hash('T-001', materials: NotificationTicketMaterial.new('T-001', @feed)),
        ticket_hash('T-002', materials: NotificationTicketMaterial.new('T-002', @feed))
      ]
    }
  end

  def recovered_first_context
    {
      notification_id: 'N-0001',
      notification_title: '第一封：工单进度通知（外层已恢复）',
      tickets: [
        ticket_hash('T-001'),
        ticket_hash('T-002',
                    summary: '工单T-002的处理摘要（资料中断，已登记恢复）',
                    materials: { material_title: '资料暂时中断，恢复后补发' })
      ]
    }
  end

  def second_notification_context
    {
      notification_id: 'N-0002',
      notification_title: '第二封：账户安全提醒',
      tickets: [ticket_hash('T-003'), ticket_hash('T-004')]
    }
  end

  def ticket_hash(id, materials: nil, summary: nil)
    {
      ticket_id: id,
      summary: summary || "工单#{id}的处理摘要",
      materials: materials || { material_title: "《#{id} 验收资料包》" }
    }
  end

  # 主验收链路：第一封内层受控错误 -> 保留最初错误 -> 外层恢复普通消息
  # -> 同一实例渲染下一封 -> 栈已退出且下一封只见自身上下文。
  def test_first_failure_then_outer_recovery_then_next_notification
    # 1) 第一封处理第二个工单时，内层渲染报受控错误。
    error = assert_raises(NotificationRecoveryInterruption) do
      @renderer.render(first_notification_context)
    end
    @original_error = error

    # 2) 以实际 stack 为据：错误确实来自 T-002 的内层资料渲染链路。
    assert_equal 'T-002', error.ticket_id
    assert_equal 'material-feed-double', error.source_name
    assert_includes error.message, '正常资料中断'
    assert_includes error.message, '资料源返回中断'
    assert error.backtrace.any? { |line| line.include?('NotificationMaterialFeed#material_title') }
    assert error.backtrace.any? { |line| line.include?('NotificationTicketMaterial#material_title') }
    assert error.backtrace.any? { |line| line.include?('mustache/context.rb') }
    assert_equal %w[T-001 T-002], @feed.calls

    # 错误抛出瞬间的真实栈（栈顶在前）：内层资料帧 -> 失败工单帧 ->
    # 第一封外层上下文 -> 被复用的 Mustache 实例（共用配置所在帧）。
    assert_equal [
      'material:T-002',
      'hash[materials,summary,ticket_id]',
      'hash[notification_id,notification_title,tickets]',
      'mustache:NotificationRecoveryRenderer'
    ], @feed.raise_snapshot

    # 3) 调用者在边界捕获，保留的就是最初那个错误对象（不包装、不替换）。
    captured_by_caller = @original_error
    assert_same error, captured_by_caller
    assert_equal 'NotificationRecoveryInterruption', captured_by_caller.class.name
    refute_empty captured_by_caller.backtrace

    # 4) 失败分支的数据必须已经退出共享栈：恢复点只剩复用实例自身帧。
    assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels
    assert_equal 1, @renderer.context.instance_variable_get(:@stack).size
    assert_nil @renderer.context[:ticket_id]
    assert_nil @renderer.context[:materials]

    # 5) 调用者决定继续外层：核查外层恢复后的普通消息，已有外层值仍可继续。
    recovered_text = @renderer.render(recovered_first_context)

    assert_includes recovered_text, '【反馈管家通知中心】'
    assert_includes recovered_text, '第一封：工单进度通知（外层已恢复）'
    assert_includes recovered_text, '通知号 N-0001'
    assert_includes recovered_text, '工单 T-001'
    assert_includes recovered_text, '《T-001 验收资料包》'
    assert_includes recovered_text, '工单 T-002'
    assert_includes recovered_text, '资料中断，已登记恢复'
    assert_includes recovered_text, '资料暂时中断，恢复后补发'
    assert_includes recovered_text, 'notify@feedback.example'
    # 面向收件人的普通消息不得把受控异常对象/堆栈直接渲染出去。
    refute_includes recovered_text, 'NotificationRecoveryInterruption'
    refute_includes recovered_text, '受控资料中断['
    # 外层恢复渲染结束后，栈仍然平衡。
    assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels

    # 6) 再开始下一封：复用同一 Mustache 实例渲染第二封通知。
    next_text = @renderer.render(second_notification_context)

    assert_includes next_text, '【反馈管家通知中心】'
    assert_includes next_text, '第二封：账户安全提醒'
    assert_includes next_text, '通知号 N-0002'
    assert_includes next_text, '工单 T-003'
    assert_includes next_text, '工单 T-004'
    assert_includes next_text, '《T-003 验收资料包》'
    assert_includes next_text, '《T-004 验收资料包》'
    # 下一封只能看到自身工单，失败分支（T-001/T-002）数据不得参与。
    refute_includes next_text, 'T-001'
    refute_includes next_text, 'T-002'
    refute_includes next_text, '受控资料中断'
    refute_includes next_text, 'material-feed-double'
    assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels
    assert_nil @renderer.context[:ticket_id]

    # 7) 以渲染出的栈探针文本为据：下一封渲染期间的查找栈只含本封外层
    #    上下文与复用实例，没有第一封/失败工单的残留帧。
    probe_text = @renderer.render(
      NotificationRecoveryScenario::PROBE_TEMPLATE,
      second_notification_context
    )
    probe_line = probe_text.lines.find { |line| line.include?('栈探针') }.strip
    assert_includes probe_line, 'hash[notification_id,notification_title,tickets]'
    assert_includes probe_line, 'mustache:NotificationRecoveryRenderer'
    refute_includes probe_line, 'T-002'
    refute_includes probe_line, 'N-0001'
    refute_includes probe_line, 'material:T-002'
    assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels

    # 8) 最初错误在整条链路结束后仍可复核（类型/消息/堆栈均未被覆盖）。
    assert_equal 'T-002', @original_error.ticket_id
    assert_includes @original_error.message, '资料源返回中断'
    assert @original_error.backtrace.length >= 3
  end

  # 同一实例连续遭遇多次“第二工单中断”，栈不得累积失败帧。
  def test_repeated_interruptions_do_not_accumulate_stack_frames
    2.times do |attempt|
      error = assert_raises(NotificationRecoveryInterruption) do
        @renderer.render(first_notification_context)
      end
      assert_equal 'T-002', error.ticket_id
      assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels,
                   "第 #{attempt + 1} 次中断后栈未复原"
    end

    next_text = @renderer.render(second_notification_context)
    assert_includes next_text, 'T-003'
    assert_includes next_text, 'T-004'
    assert_equal ['mustache:NotificationRecoveryRenderer'], current_stack_labels
  end

  # 对照：没有资料中断的完整正常通知，渲染文本逐字符合模板契约。
  def test_complete_normal_notification_renders_expected_text
    renderer = NotificationRecoveryRenderer.new
    renderer.template = NotificationRecoveryScenario::OUTER_TEMPLATE
    context = {
      notification_id: 'N-0099',
      notification_title: '完整正常通知对照',
      tickets: [
        ticket_hash('T-001'),
        ticket_hash('T-002')
      ]
    }

    expected = <<~EXPECTED
      【反馈管家通知中心】完整正常通知对照（通知号 N-0099）
      - 工单 T-001｜工单T-001的处理摘要
        资料行：《T-001 验收资料包》
      - 工单 T-002｜工单T-002的处理摘要
        资料行：《T-002 验收资料包》
      共用客服：notify@feedback.example
    EXPECTED

    assert_equal expected, renderer.render(context)
    assert_equal ['mustache:NotificationRecoveryRenderer'],
                 NotificationRecoveryScenario.stack_labels(renderer.context)
  end
end
