# -*- coding: utf-8 -*-
$LOAD_PATH.unshift File.expand_path('../lib', __dir__) unless $LOAD_PATH.include?(File.expand_path('../lib', __dir__))
require_relative 'helper'
require 'mustache'

# Regression for FB-20261205-WORK-58508 / FB-20261130-SEC-JW-130:
# layer-bound publication declaration for outbound notification renders.
#
# Scenario: one template walks three work-order records (own summary,
# explicitly empty summary, missing summary) and then accesses a nested
# partial view that only the parent layer fills with duty-only instructions.
class PublicationTest < Minitest::Test

  TEMPLATE = <<~TPL
    通知：{{service_name}}
    {{#tickets}}工单 {{id}}｜摘要=[{{summary}}]｜组合=[{{route.owner}}]｜升级=[{{escalation.note}}]
    {{/tickets}}
    {{>duty_footer}}
  TPL

  FOOTER = '嵌套视图：值班说明=[{{duty_note}}]｜获准父字段=[{{service_name}}]'

  # A view whose `duty_footer` partial is supplied inline, standing in for the
  # nested view that performs the one extra parent-layer access.
  class NotificationView < Mustache
    attr_accessor :footer_source

    def partial(name)
      return @footer_source if name.to_s == 'duty_footer' && !@footer_source.nil?
      super
    end
  end

  def setup
    @old_security_level = Mustache.context_access_security_level
  end

  def teardown
    Mustache.context_access_security_level = @old_security_level
  end

  # Three normal records: own summary / explicit empty / not filled.
  # The parent layer additionally carries a duty-only note, a parent summary
  # fallback and a parent composite source.
  def scenario_data(wrap_layers: true)
    tickets = [
      { id: 'T-101', summary: '打印机离线，已重启', route: { owner: '张三' } },
      { id: 'T-102', summary: '', route: { owner: '李四' } },
      { id: 'T-103', route: { team: '外协组' } },
    ]
    tickets.map! { |ticket| Mustache::ContextLayer.new(ticket, label: :ticket) } if wrap_layers

    {
      service_name: '工单通知平台',
      duty_note: '值班说明：夜间只接 P1，禁止外发',
      summary: '父层兜底摘要（值班口径）',
      escalation: { note: '父层升级口径：联系值班经理' },
      tickets: tickets,
    }
  end

  def external_declarative_policy
    Mustache::PublicationPolicy.external(
      name: 'notification-outbound',
      allowed_layers: [:ticket],
      allowed_segments: [:service_name],
      denied_segments: [:duty_note]
    )
  end

  def render_with(policy, data = scenario_data, template: TEMPLATE)
    view = NotificationView.new
    view.footer_source = FOOTER
    view.template = template
    view.publication_policy = policy
    [view, view.render(data)]
  end

  def ticket_line(output, ticket_id)
    output.each_line.find { |line| line.include?("工单 #{ticket_id}") }
  end

  # ---------------------------------------------------------------------------
  # Default behavior: no declaration -> classic stack fallback, unchanged.
  # ---------------------------------------------------------------------------

  def test_without_policy_classic_stack_fallback_is_preserved
    view = NotificationView.new
    view.footer_source = FOOTER
    view.template = TEMPLATE
    output = view.render(scenario_data(wrap_layers: false))

    assert_includes ticket_line(output, 'T-101'), '摘要=[打印机离线，已重启]'
    assert_includes ticket_line(output, 'T-102'), '摘要=[]'
    assert_includes ticket_line(output, 'T-103'), '摘要=[父层兜底摘要（值班口径）]'

    # Composite first segment falls back to the parent layer; later segment
    # resolves inside the parent object.
    assert_includes ticket_line(output, 'T-101'), '升级=[父层升级口径：联系值班经理]'

    # Nested partial reaches the parent-only duty note.
    assert_includes output, '嵌套视图：值班说明=[值班说明：夜间只接 P1，禁止外发]'
    assert_includes output, '获准父字段=[工单通知平台]'
  end

  # ---------------------------------------------------------------------------
  # External declaration: publication follows the actual hit layer.
  # ---------------------------------------------------------------------------

  def test_external_policy_publishes_own_summary_and_keeps_explicit_empty
    policy = external_declarative_policy
    _view, output = render_with(policy)

    line1 = ticket_line(output, 'T-101')
    line2 = ticket_line(output, 'T-102')
    line3 = ticket_line(output, 'T-103')

    assert_includes line1, '摘要=[打印机离线，已重启]'
    assert_includes line1, '组合=[张三]'

    # Explicit empty is a real hit on the ticket layer and must stay empty;
    # it must not fall through to the parent summary.
    assert_includes line2, '摘要=[]'
    assert_includes line2, '组合=[李四]'

    # Unfilled summary: the actual hit is the parent layer, which the
    # outbound declaration does not approve -> empty, no parent data leaked.
    assert_includes line3, '摘要=[]'
    refute_includes line3, '父层兜底摘要'

    # Local-first composite whose later segment is absent stays empty.
    assert_includes line3, '组合=[]'

    # Parent-sourced composite is withheld along its unapproved hit layer.
    assert_includes line1, '升级=[]'
    assert_includes line2, '升级=[]'
    assert_includes line3, '升级=[]'

    # Nested view access: duty-only parent note is withheld; explicitly
    # approved parent/shared field still publishes.
    assert_includes output, '嵌套视图：值班说明=[]'
    assert_includes output, '获准父字段=[工单通知平台]'

    refute_includes output, '值班说明：夜间只接 P1'
    refute_includes output, '父层兜底摘要'
    refute_includes output, '父层升级口径'
  end

  def test_every_rendered_source_is_explainable_from_trace
    policy = external_declarative_policy
    _view, _output = render_with(policy)
    events = policy.trace.events

    summary_events = policy.trace.for_path([:summary])
    assert_equal 3, summary_events.size, 'one summary lookup per ticket'

    own = summary_events.find { |event| event.resolution.value == '打印机离线，已重启' }
    assert_equal :allowed, own.decision.status
    assert_equal :ticket, own.resolution.layer_label
    assert_includes own.explain, 'tag=summary'

    explicit_empty = summary_events.find { |event| event.resolution.path == [:summary] && event.resolution.value == '' }
    refute_nil explicit_empty
    assert_equal :allowed, explicit_empty.decision.status
    assert_equal :ticket, explicit_empty.resolution.layer_label
    assert_equal '', explicit_empty.resolution.value
    assert_includes explicit_empty.explain, 'hit(:summary=>"")'

    missing = summary_events.find { |event| event.decision.denied? }
    refute_nil missing, 'the unfilled ticket must resolve at the parent layer and be denied'
    assert_equal 'Hash', missing.resolution.layer_descriptor
    assert_equal '父层兜底摘要（值班口径）', missing.resolution.value
    assert_includes missing.decision.reason, 'not covered'

    duty = policy.trace.for_path([:duty_note]).first
    assert_equal :denied, duty.decision.status
    assert_equal 'Hash', duty.resolution.layer_descriptor
    assert_includes duty.explain, 'tag=duty_note'

    service_events = policy.trace.for_path([:service_name])
    assert_equal 2, service_events.size, 'header plus nested partial'
    assert service_events.all? { |event| event.decision.allowed? }

    composite = policy.trace.for_path([:route, :owner]).find do |event|
      event.resolution.segments.any? { |segment| segment.key == :owner && !segment.found? }
    end
    refute_nil composite, 'T-103 route.owner must record the missing later segment'
    assert_equal :miss, composite.decision.status

    explanations = policy.trace.explanations
    assert_equal events.size, explanations.size
    explanations.each { |line| assert_match(/^(ALLOWED|DENIED|MISS) \[\d+\] tag=/, line) }
  end

  def test_block_rule_classifies_plain_hash_layers_by_actual_frame
    tickets = [
      { layer: 'ticket', id: 'T-101', summary: '自己的摘要', route: { owner: '王五' } },
      { layer: 'ticket', id: 'T-102', summary: '', route: { owner: '赵六' } },
      { layer: 'ticket', id: 'T-103', route: {} },
    ]
    data = scenario_data(wrap_layers: false).merge(tickets: tickets)

    policy = Mustache::PublicationPolicy.external do |source|
      frame = source.frame
      next true if frame.is_a?(Hash) && frame[:layer] == 'ticket'
      source.terminal_key == :service_name
    end

    _view, output = render_with(policy, data)

    assert_includes ticket_line(output, 'T-101'), '摘要=[自己的摘要]'
    assert_includes ticket_line(output, 'T-102'), '摘要=[]'
    assert_includes ticket_line(output, 'T-103'), '摘要=[]'
    assert_includes output, '获准父字段=[工单通知平台]'
    refute_includes output, '值班说明：夜间只接 P1'
    refute_includes output, '父层兜底摘要'

    summary_events = policy.trace.for_path([:summary])
    empty_event = summary_events.find { |event| event.resolution.value == '' }
    assert_equal :allowed, empty_event.decision.status
    denied_parent = summary_events.find { |event| event.decision.denied? }
    assert_equal :denied, denied_parent.decision.status
  end

  def test_internal_channel_keeps_parent_fallback_and_approved_parent_data
    policy = Mustache::PublicationPolicy.internal(name: 'intranet-preview')
    _view, output = render_with(policy)

    assert_includes ticket_line(output, 'T-103'), '摘要=[父层兜底摘要（值班口径）]'
    assert_includes output, '值班说明=[值班说明：夜间只接 P1，禁止外发]'
    assert_includes output, '获准父字段=[工单通知平台]'

    assert policy.trace.events.none? { |event| event.decision.denied? }
    assert policy.trace.for_path([:duty_note]).first.decision.allowed?
  end

  def test_strict_policy_raises_publication_denied
    policy = Mustache::PublicationPolicy.external(
      strict: true, allowed_layers: [:ticket]
    )
    view = NotificationView.new
    view.footer_source = '嵌套值班=[{{duty_note}}]'
    view.template = "{{#tickets}}工单 {{id}} 摘要=[{{summary}}]{{/tickets}}{{>duty_footer}}"
    view.publication_policy = policy

    data = {
      duty_note: '值班机密-STRICT',
      tickets: [
        Mustache::ContextLayer.new({ id: 'T-1', summary: '自有摘要一' }, label: :ticket),
        Mustache::ContextLayer.new({ id: 'T-2', summary: '自有摘要二' }, label: :ticket),
      ],
    }

    error = assert_raises Mustache::PublicationDenied do
      view.render(data)
    end
    assert_kind_of Mustache::ContextMiss, error
    assert_includes error.message, 'duty_note'
  end

  def test_publication_can_be_declared_per_render_and_on_class
    policy = external_declarative_policy
    template = "Hello {{service_name}}:{{duty_note}}"
    data = { service_name: '平台', duty_note: '值班机密' }

    output = Mustache.render(template, data, publication: policy)
    assert_equal 'Hello 平台:', output
    assert_equal :denied, policy.trace.for_path([:duty_note]).first.decision.status

    view_class = Class.new(NotificationView)
    view_class.publication_policy = Mustache::PublicationPolicy.external(
      allowed_segments: [:service_name]
    )
    rendered = view_class.render('{{service_name}}/{{duty_note}}', data)
    assert_equal '平台/', rendered
  end

  def test_context_resolve_source_reports_layer_and_segments_directly
    view = Mustache.new
    context = view.context

    context.push({ summary: '父层值', nested: { deep: 'x' } })
    resolution = context.resolve_source([:summary])
    assert resolution.found?
    assert_equal '父层值', resolution.value
    assert_equal Hash, resolution.frame.class
    assert_equal 'Hash', resolution.layer_descriptor

    context.push(Mustache::ContextLayer.new({ summary: '工单自己的空值' }, label: :ticket))
    child = context.resolve_source([:summary])
    assert_equal :ticket, child.layer_label
    assert_equal '工单自己的空值', child.value

    dotted = context.resolve_source([:nested, :deep])
    assert dotted.found?
    assert_equal 'x', dotted.value
    assert_equal [:nested, :deep], dotted.segments.map(&:key)
    assert_equal true, dotted.segments.first.found?
    assert_equal true, dotted.segments.last.found?
  end

  def test_policy_coercion_forms
    assert_nil Mustache::PublicationPolicy.coerce(nil)
    assert Mustache::PublicationPolicy.coerce(:external).external?
    assert Mustache::PublicationPolicy.coerce('外发').external?
    assert Mustache::PublicationPolicy.coerce(:internal).internal?

    from_hash = Mustache::PublicationPolicy.coerce(
      channel: :external, allowed_layers: [:ticket], denied_segments: [:duty_note]
    )
    assert from_hash.external?
    assert_equal [:ticket], from_hash.allowed_layers
    assert_equal [:duty_note], from_hash.denied_segments

    rule = ->(source) { source.terminal_key == :ok }
    from_proc = Mustache::PublicationPolicy.coerce(rule)
    assert from_proc.external?
    assert_same rule, from_proc.rule

    policy = external_declarative_policy
    assert_same policy, Mustache::PublicationPolicy.coerce(policy)
  end

  def test_policy_composes_with_context_access_security_level
    Mustache.context_access_security_level = 4 # Hash-only access
    policy = external_declarative_policy
    _view, output = render_with(policy)

    assert_includes ticket_line(output, 'T-101'), '摘要=[打印机离线，已重启]'
    assert_includes output, '嵌套视图：值班说明=[]'
    refute_includes output, '值班说明：夜间只接 P1'
  end

  def test_policy_on_owning_view_still_applies_through_nested_mustache_frame
    # A nested Mustache view pushed as a section frame has no policy of its
    # own; the owning notification view's declaration must still govern the
    # parent-layer lookup performed inside that nested view.
    nested = Class.new(Mustache) do
      def duty_note
        '嵌套视图自己的值班说明'
      end
    end.new

    policy = Mustache::PublicationPolicy.external(
      rule: ->(source) { source.terminal_key == :service_name }
    )

    view = NotificationView.new
    view.publication_policy = policy
    view.template = '外层={{service_name}}｜嵌套={{#nested}}[{{duty_note}}]{{/nested}}'

    output = view.render(
      service_name: '工单通知平台',
      duty_note: '父层值班说明（机密）',
      nested: nested
    )

    assert_includes output, '外层=工单通知平台'
    # The nested frame answers `duty_note` itself (a method on the nested
    # view); the rule refuses that source because only service_name is allowed.
    assert_includes output, '嵌套=[]'
    refute_includes output, '嵌套视图自己的值班说明'
    refute_includes output, '父层值班说明（机密）'
    denied = policy.trace.for_path([:duty_note])
    assert denied.any? { |event| event.decision.denied? }
  end
end
