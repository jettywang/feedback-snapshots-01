# -*- coding: utf-8 -*-
require_relative 'helper'
require 'mustache/notification'

class NotificationTest < Minitest::Test
  TEMPLATE = File.read(File.expand_path('fixtures/notifications/business_notification.mustache', __dir__))
  FOOTER = File.read(File.expand_path('fixtures/notifications/footer.mustache', __dir__))
  FIXTURE_DIR = File.expand_path('fixtures/notifications', __dir__)

  LABEL = '<b>same label</b>'.freeze

  def setup
    Mustache::Notification.reset!
    @registry = Mustache::Notification.registry
    @registry.register(:layout_slot, LABEL)
  end

  def data
    {
      :layout_slot => LABEL,
      :report_slot => LABEL,
      :title => 'Hi <there>',
      :inherited_text => '<i>old</i>',
      :footer_note => 'foot & co'
    }
  end

  def sources
    {
      :layout_slot => :layout,
      :report_slot => :report,
      :title => :report,
      :inherited_text => :unknown,
      :footer_note => :report
    }
  end

  def build_renderer(policy)
    Mustache::Notification::Renderer.new(:policy => policy, :registry => @registry)
  end

  def render(policy, overrides = {})
    build_renderer(policy).render(
      TEMPLATE,
      data.merge(overrides[:data] || {}),
      :sources => sources.merge(overrides[:sources] || {}),
      :partials => { :footer => FOOTER }
    )
  end

  # Default policy stays legacy so existing templates keep producing mail.
  def test_default_policy_is_legacy
    assert_equal :legacy, Mustache::Notification.default_policy
    assert_equal :legacy, build_renderer(:legacy).policy
  end

  def test_legacy_keeps_historical_output
    expected = <<~HTML
      <div class="notice">
        <div class="layout"><b>same label</b></div>
        <h1>Hi &lt;there&gt;</h1>
        <p><b>same label</b></p>
        <p><i>old</i></p>
        <footer>foot &amp; co</footer>
      </div>
    HTML

    assert_equal expected, render(:legacy)
  end

  # Under strict, user report text and unproven legacy data are visible
  # text even through triple-brace tags; the registered layout keeps markup.
  def test_strict_escapes_report_and_unknown_but_keeps_approved_layout
    expected = <<~HTML
      <div class="notice">
        <div class="layout"><b>same label</b></div>
        <h1>Hi &lt;there&gt;</h1>
        <p>&lt;b&gt;same label&lt;/b&gt;</p>
        <p>&lt;i&gt;old&lt;/i&gt;</p>
        <footer>foot &amp; co</footer>
      </div>
    HTML

    assert_equal expected, render(:strict)
  end

  # The two inputs carry identical plain label text; provenance decides.
  def test_identical_text_is_split_by_value_source
    strict = render(:strict)

    assert_includes strict, '<div class="layout"><b>same label</b></div>'
    assert_includes strict, '<p>&lt;b&gt;same label&lt;/b&gt;</p>'
  end

  # A report snippet must never gain layout privileges just because its
  # visible text equals an approved fragment.
  def test_report_text_matching_layout_is_still_escaped
    output = render(:strict)

    assert_equal LABEL, data[:report_slot]
    assert_equal LABEL, data[:layout_slot]
    assert_includes output, '<p>&lt;b&gt;same label&lt;/b&gt;</p>'
  end

  # Unproven migrated data is public text under the strict policy.
  def test_unknown_source_is_public_text_under_strict
    assert_includes render(:strict), '<p>&lt;i&gt;old&lt;/i&gt;</p>'
    assert_includes render(:legacy), '<p><i>old</i></p>'
  end

  # A changed or unregistered layout fragment is rejected, never emitted raw.
  def test_unregistered_or_changed_layout_is_rejected
    assert_raises(Mustache::Notification::UnregisteredLayoutError) do
      render(:strict, :data => { :layout_slot => '<b>tampered</b>' })
    end

    other_registry = Mustache::Notification::LayoutRegistry.new
    renderer = Mustache::Notification::Renderer.new(:policy => :strict, :registry => other_registry)
    assert_raises(Mustache::Notification::UnregisteredLayoutError) do
      renderer.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })
    end
  end

  # Explicitly constructed snippets carry their provenance themselves.
  def test_explicit_snippets_keep_their_source
    payload = {
      :layout_slot => Mustache::Notification.snippet(LABEL, :layout),
      :report_slot => Mustache::Notification.snippet(LABEL, :report)
    }
    output = build_renderer(:strict).render(
      '<div>{{{layout_slot}}}</div><p>{{{report_slot}}}</p>',
      payload
    )

    assert_equal '<div><b>same label</b></div><p>&lt;b&gt;same label&lt;/b&gt;</p>', output
  end

  # Switching the policy on a live renderer must not recompile: the cached
  # template follows the current policy, and rolling back restores output.
  def test_policy_switch_and_rollback_reuse_cached_template
    renderer = build_renderer(:legacy)

    before = renderer.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })
    assert renderer.compiled?

    renderer.policy = :strict
    after_switch = renderer.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })
    refute_equal before, after_switch
    assert_includes after_switch, '<p>&lt;b&gt;same label&lt;/b&gt;</p>'

    renderer.policy = :legacy
    after_rollback = renderer.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })
    assert_equal before, after_rollback
    assert_equal 1, renderer.instance_variable_get(:@compiled_templates).size
  end

  # The migration can be rolled out one notification at a time.
  def test_one_notification_upgraded_while_another_stays_legacy
    upgraded = build_renderer(:strict)
    unchanged = build_renderer(:legacy)

    strict_html = upgraded.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })
    legacy_html = unchanged.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })

    assert_includes strict_html, '<p>&lt;b&gt;same label&lt;/b&gt;</p>'
    assert_includes legacy_html, '<p><b>same label</b></p>'
    assert_equal :strict, upgraded.policy
    assert_equal :legacy, unchanged.policy
  end

  # Internal preview still exposes the original content under strict,
  # while its html entry matches the normal output entry.
  def test_preview_preserves_raw_content_and_matches_html_entry
    renderer = build_renderer(:strict)
    preview = renderer.render_preview(
      TEMPLATE,
      data,
      :sources => sources,
      :partials => { :footer => FOOTER }
    )
    normal = renderer.render(TEMPLATE, data, :sources => sources, :partials => { :footer => FOOTER })

    assert_equal normal, preview.html
    assert_equal :strict, preview.policy
    assert_equal LABEL, preview.raw_values[:report_slot]
    assert_equal '<i>old</i>', preview.raw_values[:inherited_text]
    assert_equal :report, preview.sources[:report_slot]
    assert_equal(
      {
        :html => normal,
        :policy => :strict,
        :raw_values => preview.raw_values,
        :sources => preview.sources
      },
      preview.to_h
    )
  end

  # Named templates load from disk and cache the compiled object.
  def test_named_template_is_loaded_and_cached
    Dir.chdir(FIXTURE_DIR) do
      renderer = build_renderer(:strict)
      output = renderer.render(:business_notification, data,
                               :sources => sources,
                               :partials => { :footer => FOOTER })

      assert_includes output, '<p>&lt;b&gt;same label&lt;/b&gt;</p>'
      assert renderer.compiled?(:business_notification)
    end
  end

  def test_unknown_policy_and_unknown_source_are_rejected
    assert_raises(ArgumentError) { build_renderer(:nope) }
    renderer = build_renderer(:legacy)
    assert_raises(ArgumentError) { renderer.policy = :nope }
    assert_raises(ArgumentError) { Mustache::Notification.snippet('x', :nope) }
    assert_raises(ArgumentError) { Mustache::Notification.default_policy = :nope }
  end

  # The global switch affects renderers that rely on the default, while a
  # renderer with a pinned policy is untouched.
  def test_global_default_switch_is_observed_by_unpinned_renderers
    pinned = build_renderer(:legacy)
    unpinned = Mustache::Notification::Renderer.new(:registry => @registry)

    Mustache::Notification.default_policy = :strict
    assert_equal :legacy, pinned.policy
    assert_equal :strict, unpinned.policy
  ensure
    Mustache::Notification.default_policy = :legacy
  end

  # Plain strings without a declared source are treated as unproven data.
  def test_plain_strings_default_to_unknown_source
    output = build_renderer(:strict).render('<p>{{{note}}}</p>', { :note => '<em>x</em>' })

    assert_equal '<p>&lt;em&gt;x&lt;/em&gt;</p>', output
  end

  # The stock Mustache entry points are unaffected by the optional module.
  def test_stock_mustache_rendering_is_unchanged
    output = Mustache.render('<h1>{{title}}</h1><h1>{{{title}}}</h1>', :title => 'Bear > Shark')

    assert_equal '<h1>Bear &gt; Shark</h1><h1>Bear > Shark</h1>', output
  end
end
