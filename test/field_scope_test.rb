# -*- coding: utf-8 -*-
require_relative 'helper'

# Demonstrates field-level render scoping for a notification system.
#
# A record (the "local view") is interleaved through two kinds of
# notifications. A public notification may only read its summary field,
# while an internal preview may additionally read the on-call note.
# Registered text helpers feed their output back through Mustache, and that
# re-render must inherit the approved field scope instead of falling back to
# the whole backend view.
class FieldScopeTest < Minitest::Test
  TEMPLATE = "{{#dynamic_summary}}{{summary}}::{{detail_line}}{{/dynamic_summary}}"

  # A Mustache view with two registered text helpers. `dynamic_summary` is the
  # dynamic section helper whose returned text gets re-rendered; it nests a
  # call to the second helper `detail_line`.
  class NotificationView < Mustache
    self.template = TEMPLATE

    attr_reader :helper_errors

    def initialize(*args)
      super
      @helper_errors = []
    end

    # Dynamic section helper: returns Mustache source which the generator
    # re-renders through a duplicated context.
    def dynamic_summary
      inner = "{{summary}}::{{detail_line}}"
      proc { inner }
    end

    # Second-layer registered text helper. It reads fields through the
    # context, so its reads stay inside the active scope. An out-of-scope read
    # raises a normal content-read error which the helper can absorb while the
    # outer render keeps going.
    def detail_line
      line = "note(#{context[:summary]}"
      begin
        line << "|oncall=#{context[:oncall]})"
      rescue Mustache::ContextMiss => e
        @helper_errors << e
        line << "|oncall=restricted)"
      end
      line
    end
  end

  def record
    { "summary" => "disk 90%", "oncall" => "alice-pager" }
  end

  def public_view
    view = NotificationView.new
    view.allowed_fields = [:summary]
    view
  end

  def internal_view
    view = NotificationView.new
    view.allowed_fields = [:summary, :oncall]
    view
  end

  def test_public_notification_only_reads_summary_and_blocks_oncall
    view = public_view
    output = view.render(record)

    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", output
    refute_includes output, "alice-pager"
    assert_equal ["summary"], view.accessed_fields
    assert_equal ["oncall"], view.denied_fields
    assert view.context.field_restricted?
  end

  def test_internal_preview_may_read_the_oncall_note
    view = internal_view
    output = view.render(record)

    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", output
    assert_includes output, "alice-pager"
    assert_equal ["summary", "oncall"], view.accessed_fields
    assert_equal [], view.denied_fields
  end

  def test_dynamic_rerender_inherits_scope_through_duplicated_context
    # The section's proc text is re-rendered via ctx.dup; the oncall read made
    # inside that nested render must still be refused in the public scope.
    view = public_view
    view.render(record)

    assert_equal ["oncall"], view.denied_fields
    assert_equal 1, view.helper_errors.size
    assert_kind_of Mustache::ContextMiss, view.helper_errors.first
  end

  def test_nested_helper_only_adds_output_within_its_own_scope
    public_output = public_view.render(record)
    internal_output = internal_view.render(record)

    # The nested helper contributes text, never the full backend view.
    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", public_output
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", internal_output
    refute_includes public_output, record.inspect
  end

  def test_interleaved_notifications_keep_their_own_scopes
    public_one = public_view
    internal = internal_view
    public_two = public_view

    r1 = public_one.render(record)
    r2 = internal.render(record)
    r3 = public_two.render(record)

    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", r1
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", r2
    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", r3

    assert_equal ["summary"], public_one.accessed_fields
    assert_equal ["oncall"], public_one.denied_fields
    assert_equal ["summary", "oncall"], internal.accessed_fields
    assert_equal [], internal.denied_fields
    assert_equal ["summary"], public_two.accessed_fields
    assert_equal ["oncall"], public_two.denied_fields
  end

  def test_inner_error_does_not_escape_into_the_next_notification
    failing = public_view
    failing.render(record)
    assert_equal ["oncall"], failing.denied_fields

    # Starting a fresh notification selects its own scope again.
    follow_up = internal_view
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)",
                 follow_up.render(record)
    assert_equal [], follow_up.denied_fields
  end

  def test_second_layer_helper_reports_a_normal_content_read_error
    view = NotificationView.new
    view.allowed_fields = [:summary]

    # Calling the registered helper directly in restricted mode still routes
    # the oncall read through the gate and raises a ContextMiss.
    error = assert_raises(Mustache::ContextMiss) do
      view.context.fetch(:oncall)
    end
    assert_includes error.message, "oncall"
    assert_equal ["oncall"], view.denied_fields
  end

  def test_unrestricted_static_notification_keeps_working
    view = NotificationView.new
    output = view.render(record)

    refute view.context.field_restricted?
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", output
    assert_equal [], view.denied_fields
  end

  def test_existing_static_lambda_mode_is_unchanged
    view = NotificationView.new(:static_lambdas => true)
    output = view.render(record)

    # Static lambdas still render and no field scope is imposed by default.
    refute view.context.field_restricted?
    assert_includes output, "disk 90%"
  end

  def test_variable_lambda_still_re_renders_dynamically_with_scope
    view = Mustache.new
    view.template = "{{name}}"
    view[:name] = lambda { "{{dynamic_name}}" }
    view[:dynamic_name] = "Chris"
    view.allowed_fields = [:name, :dynamic_name]

    assert_equal "Chris", view.render
    assert_equal ["name", "dynamic_name"], view.accessed_fields
  end

  def test_compiled_template_is_reused_across_scoped_renders
    klass = Class.new(NotificationView)
    klass.template = TEMPLATE
    compiled = klass.template

    first = klass.new
    first.allowed_fields = [:summary]
    second = klass.new
    second.allowed_fields = [:summary, :oncall]
    third = klass.new
    third.allowed_fields = [:summary]

    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", first.render(record)
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", second.render(record)
    # A second pass over the already-compiled template keeps the scope correct.
    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", third.render(record)
    assert_same compiled, klass.template
    assert_equal ["oncall"], first.denied_fields
    assert_equal [], second.denied_fields
    assert_equal ["oncall"], third.denied_fields
  end

  def test_static_render_after_scoped_render_is_unrestricted
    scoped = public_view
    scoped.render(record)
    assert scoped.context.field_restricted?

    static = NotificationView.new
    refute static.context.field_restricted?
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)",
                 static.render(record)
    assert_equal [], static.denied_fields
  end

  def test_class_level_scope_is_honored_and_overridable
    klass = Class.new(NotificationView)
    klass.template = TEMPLATE
    klass.allowed_fields = [:summary]

    scoped = klass.new
    assert_equal "disk 90%::note(disk 90%|oncall=restricted)", scoped.render(record)
    assert_equal ["oncall"], scoped.denied_fields

    widened = klass.new
    widened.allowed_fields = [:summary, :oncall]
    assert_equal "disk 90%::note(disk 90%|oncall=alice-pager)", widened.render(record)
  ensure
    klass.allowed_fields = nil
  end
end
