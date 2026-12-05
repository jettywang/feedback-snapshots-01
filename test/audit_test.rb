require_relative 'helper'

# A "normal" template that switches delimiters partway through. The earlier
# `{{ example }}` text must survive as literal body text once the delimiters
# change, while later tags read real fields.
MID_SWITCH_TEMPLATE = <<~EOS.freeze
Header {{title}}
{{=<% %>=}}
Keep {{example}} as body text.
<% value %>
<%=| |%>
|# items |
| name | ({{legacy}} stays literal)
|/ items |
|={{ }}|
Footer {{closing}}
EOS

# A template written entirely with the old `{{ }}` delimiters.
OLD_STYLE_TEMPLATE = <<~EOS.freeze
Hello {{name}}
You have {{count}} messages.
EOS

class ParserSourcePositionTest < Minitest::Test
  def test_positions_default_off
    parser = Mustache::Parser.new
    parser.compile("Hi {{name}}")
    assert_equal [], parser.positions
  end

  def test_positions_record_type_span_and_active_delimiters
    parser = Mustache::Parser.new(source_position: true)
    parser.compile(MID_SWITCH_TEMPLATE)

    first = parser.positions.first
    assert_equal :etag, first[:type]
    assert_equal ["title"], first[:fetch]
    assert_equal "{{", first[:otag]
    assert_equal "}}", first[:ctag]
    assert_equal "{{title}}", MID_SWITCH_TEMPLATE.byteslice(first[:start]...first[:end])
    assert_equal 1, first[:line]
    assert first[:end] > first[:start]
  end

  def test_positions_follow_mid_template_delimiter_changes
    parser = Mustache::Parser.new(source_position: true)
    parser.compile(MID_SWITCH_TEMPLATE)

    value_tag = parser.positions.find { |p| p[:content] == "value" }
    assert_equal "<%", value_tag[:otag]
    assert_equal "%>", value_tag[:ctag]
    assert_equal "<% value %>", MID_SWITCH_TEMPLATE.byteslice(value_tag[:start]...value_tag[:end])

    item_name = parser.positions.find { |p| p[:content] == "name" }
    assert_equal "|", item_name[:otag]
    assert_equal "|", item_name[:ctag]

    closing = parser.positions.find { |p| p[:content] == "closing" }
    assert_equal "{{", closing[:otag]
    assert_equal "}}", closing[:ctag]
  end

  def test_delimiter_record_keeps_previous_delimiters
    parser = Mustache::Parser.new(source_position: true)
    parser.compile(MID_SWITCH_TEMPLATE)

    first_switch = parser.positions.find { |p| p[:type] == :delimiter }
    assert_equal "{{", first_switch[:otag]
    assert_equal "}}", first_switch[:ctag]
    assert_equal "<% %>", first_switch[:content]
  end

  def test_literal_double_braces_are_not_real_positions
    parser = Mustache::Parser.new(source_position: true)
    parser.compile(MID_SWITCH_TEMPLATE)

    recognized = parser.positions.map { |p| p[:content] }
    refute_includes recognized, "example"
    refute_includes recognized, "legacy"
  end

  def test_positions_reset_per_compile
    parser = Mustache::Parser.new(source_position: true)
    parser.compile("{{a}}")
    parser.compile("{{b}}")
    assert_equal [["b"]], parser.positions.map { |p| p[:fetch] }
  end
end

class TemplateAuditTest < Minitest::Test
  def test_audit_lists_only_fields_actually_read
    audit = Mustache::Template.new(MID_SWITCH_TEMPLATE).audit

    assert_equal %w[title value items name closing], audit.fields
    assert_equal [:etag, :etag, :section, :etag, :etag],
      audit.data_reads.map { |r| r[:type] }
  end

  def test_audit_traces_each_read_to_its_source_span
    audit = Mustache::Template.new(MID_SWITCH_TEMPLATE).audit

    audit.data_reads.each do |read|
      slice = MID_SWITCH_TEMPLATE.byteslice(read[:start]...read[:end])
      assert_includes slice, read[:field].split(".").last
      assert_equal read[:otag], slice[0...read[:otag].length]
    end
  end

  def test_audit_marks_example_like_double_braces_as_literal_body
    audit = Mustache::Template.new(MID_SWITCH_TEMPLATE).audit

    literals = audit.literal_tags.map { |tag| tag[:inner] }
    assert_includes literals, "example"
    assert_includes literals, "legacy"

    audit.literal_tags.each do |tag|
      assert_equal "{{#{tag[:inner]}}}", tag[:text]
      refute_includes audit.fields, tag[:inner]
    end
  end

  def test_audit_records_delimiter_boundaries_in_order
    audit = Mustache::Template.new(MID_SWITCH_TEMPLATE).audit

    boundaries = audit.delimiter_changes
    assert_equal [["{{", "}}"], ["<%", "%>"], ["|", "|"]],
      boundaries.map { |b| [b[:previous_otag], b[:previous_ctag]] }
    assert_equal [["<%", "%>"], ["|", "|"], ["{{", "}}"]],
      boundaries.map { |b| [b[:otag], b[:ctag]] }
  end

  def test_audit_of_plain_old_style_template_has_no_literals
    audit = Mustache::Template.new(OLD_STYLE_TEMPLATE).audit

    assert_equal %w[name count], audit.fields
    assert_equal [], audit.literal_tags
    assert_equal [], audit.delimiter_changes
  end

  def test_audit_positions_agree_with_parser_tokens
    template = Mustache::Template.new(MID_SWITCH_TEMPLATE)
    token_lines = collect_token_lines(template.tokens).sort
    audit_lines = template.audit.data_reads.map { |r| r[:line] }.sort
    assert_equal token_lines, audit_lines

    # Every parser-recognized tag must correspond to a full-span audit read,
    # and the two coordinate systems must agree on the underlying source.
    source = template.source
    template.audit.data_reads.each do |read|
      slice = source.byteslice(read[:start]...read[:end])
      assert slice.start_with?(read[:otag]), "span does not start on active otag"
      assert slice.end_with?(read[:ctag]), "span does not end on active ctag"
    end
  end

  def test_audit_handles_dotted_and_unescaped_fields
    template = Mustache::Template.new("{{user.email}} and {{{html}}}")
    assert_equal %w[user.email html], template.audit.fields
    raw = template.audit.data_reads.find { |r| r[:field] == "html" }
    assert_equal "{{{html}}}", template.source.byteslice(raw[:start]...raw[:end])
  end

  private

  def collect_token_lines(tokens)
    tokens.each_with_object([]) do |token, lines|
      next unless token.is_a?(Array) && token.first == :mustache
      if [:etag, :utag, :section, :inverted_section, :partial].include?(token[1])
        lines << token[3][0]
        lines.concat(collect_token_lines(token[4])) if token[4].is_a?(Array)
      end
    end
  end
end

class TemplateAuditCacheTest < Minitest::Test
  def test_audit_is_memoized_in_its_own_cache
    template = Mustache::Template.new(MID_SWITCH_TEMPLATE)
    assert_same template.audit, template.audit
  end

  def test_audit_does_not_compile_render_and_render_keeps_its_cache
    view = Mustache.new
    view[:title] = "T"
    view[:value] = "V"
    view[:closing] = "C"
    view[:items] = [{ name: "one" }]

    template = Mustache::Template.new(MID_SWITCH_TEMPLATE)

    template.audit
    assert_equal Mustache::Template, template.method(:render).owner

    rendered = template.render(view.context)
    compiled_owner = template.method(:render).owner
    refute_equal Mustache::Template, compiled_owner
    assert_includes rendered, "T"
    assert_includes rendered, "{{example}}"
    assert_includes rendered, "one"

    # Running the audit neither rebuilds nor invalidates the compiled render.
    template.audit
    assert_same compiled_owner, template.method(:render).owner
  end

  def test_three_template_flow_reuses_first_template_without_pollution
    first = Mustache::Template.new(MID_SWITCH_TEMPLATE)
    second = Mustache::Template.new(OLD_STYLE_TEMPLATE)

    # Open the mid-switch template and audit it.
    first_audit = first.audit
    assert_includes first_audit.literal_tags.map { |t| t[:inner] }, "example"

    # Visit the old-style template; its audit must not inherit delimiter state.
    second_audit = second.audit
    assert_equal %w[name count], second_audit.fields
    assert_equal [], second_audit.literal_tags

    # Re-read the first template: memoized result and unchanged conclusions.
    assert_same first_audit, first.audit
    assert_equal %w[title value items name closing], first.audit.fields
    assert_includes first.audit.literal_tags.map { |t| t[:inner] }, "legacy"

    # The two templates keep fully independent audit caches.
    refute_same first.audit, second.audit
  end
end
