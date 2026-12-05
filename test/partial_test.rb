require_relative 'helper'
require 'fileutils'
require 'tmpdir'

class PartialTest < Minitest::Test
  def test_view_partial
    assert_equal <<-end_partial.strip, PartialWithModule.render
<h1>Welcome</h1>
Hello Bob
You have just won $100000!

<h3>Fair enough, right?</h3>
end_partial
  end

  def test_partial_with_slashes
    klass = Class.new(Mustache)
    klass.template = '{{> test/fixtures/inner_partial}}'
    view = klass.new
    view[:title] = 'success'

    assert_equal "Again, success!", view.render
  end

  def test_partial_inlining
    view = Mustache.new :inline_partials_at_compile_time => true
    view.template = '{{> test/fixtures/inner_partial}}'
    view[:title] = 'success'

    # Test the rendered result first
    assert_equal "Again, success!", view.render

    # Now the template should be compiled.
    # There should be no :partial instruction as the partial has been in-lined.
    assert_equal false, view.template.tokens.flatten.include?(:partial)
  end

  def test_view_partial_inherits_context
    klass = Class.new(TemplatePartial)
    view = klass.new
    view.template_path = File.dirname(__FILE__) + '/fixtures'
    view[:titles] = [{:title => :One}, {:title => :Two}]
    view.template = <<-end_template
<h1>Context Test</h1>
<ul>
{{#titles}}
<li>{{>inner_partial}}</li>
{{/titles}}
</ul>
end_template
    assert_equal <<-end_partial, view.render
<h1>Context Test</h1>
<ul>
<li>Again, One!</li>
<li>Again, Two!</li>
</ul>
end_partial
  end

  def test_view_partial_inherits_context_of_class_methods
    klass = Class.new(TemplatePartial)
    klass.template_path = File.dirname(__FILE__) + '/fixtures'
    klass.send(:define_method, :titles) do
      [{:title => :One}, {:title => :Two}]
    end
    view = klass.new
    view.template = <<-end_template
<h1>Context Test</h1>
<ul>
{{#titles}}
<li>{{>inner_partial}}</li>
{{/titles}}
</ul>
end_template
    assert_equal <<-end_partial, view.render
<h1>Context Test</h1>
<ul>
<li>Again, One!</li>
<li>Again, Two!</li>
</ul>
end_partial
  end

  def test_template_partial
    assert_equal <<-end_partial.strip, TemplatePartial.render
<h1>Welcome</h1>
Again, Welcome!
end_partial
  end

  def test_template_partial_with_custom_extension
    partial = Class.new(TemplatePartial)
    partial.template_extension = 'txt'
    partial.template_path = File.dirname(__FILE__) + '/fixtures'

    assert_equal <<-end_partial.strip, partial.render.strip
Welcome
-------

## Again, Welcome! ##
end_partial
  end

  def test_recursive_partials
    assert_equal <<-end_partial, Recursive.render
It works!
end_partial
  end

  def test_crazy_recursive_partials
    assert_equal <<-end_partial.strip, CrazyRecursive.render
<html>
  <body>
    <ul>
      <li>
        1
        <ul>
          <li>
            2
            <ul>
              <li>
                3
                <ul>
                </ul>
              </li>
            </ul>
          </li>
          <li>
            4
            <ul>
              <li>
                5
                <ul>
                  <li>
                    6
                    <ul>
                    </ul>
                  </li>
                </ul>
              </li>
            </ul>
          </li>
        </ul>
      </li>
    </ul>
  </body>
</html>
end_partial
  end

  def test_partials_use_proper_context
    assert_equal "OuterThing OuterThing", OuterThing.render('{{name}} {{> p}}')

    assert_equal "InnerThing InnerThing", InnerThing.render('{{name}} {{> p}}')

    assert_equal "OuterThing InnerThing InnerThing",
      OuterThing.render('{{name}} {{#inner}}{{name}} {{> p}}{{/inner}}')
  end

  def test_partials_render_returned_strings
    assert_equal "ok", MiddleThing.render('{{> some_partial }}')
  end

  def test_cached_footer_and_nested_partial_follow_the_current_template_root
    with_app_templates do |root, app_a, app_b|
      klass = Class.new(Mustache)
      klass.template_name = 'footer'

      app_a_footer = "A footer\n{{> legal}}\n"
      app_a_legal = "A legal\n"
      app_b_footer = "B footer\n{{> legal}}\n"
      app_b_legal = "B legal\n"

      # A: first read from A's root.
      klass.template_path = app_a
      view_a = klass.new
      assert_template_state view_a, app_a, app_a_footer, app_a_legal, "A footer\nA legal\n"
      first_a_footer = view_a.template
      first_a_legal = partial_template(view_a, app_a, app_a_legal)

      # B: load B's footer and its own same-name nested fragment.
      klass.template_path = app_b
      view_b = klass.new
      assert_template_state view_b, app_b, app_b_footer, app_b_legal, "B footer\nB legal\n"

      # The cached A footer still carries A's root, so rendering it while
      # the current root is B must use A's fragment and A's cached partial.
      assert_template_state view_a, app_a, app_a_footer, app_a_legal, "A footer\nA legal\n"
      assert_same first_a_footer, view_a.template
      assert_same first_a_legal, partial_template(view_a, app_a, app_a_legal)

      # A: return to A. The first A templates are reused.
      klass.template_path = app_a
      assert_template_state view_a, app_a, app_a_footer, app_a_legal, "A footer\nA legal\n"
      assert_same first_a_footer, view_a.template
      assert_same first_a_legal, partial_template(view_a, app_a, app_a_legal)
    end
  end

  def test_cached_footer_does_not_fall_back_to_the_other_app_root
    with_app_templates(only: 'B') do |root, app_a, app_b|
      klass = Class.new(Mustache)
      klass.template_name = 'footer'

      # Only B has footer and legal.
      klass.template_path = app_b
      view_b = klass.new
      assert_template_state view_b, app_b, "B footer\n{{> legal}}\n", "B legal\n", "B footer\nB legal\n"

      # A has no footer or legal. The approved B copy must not cover for A.
      klass.template_path = app_a
      view_a = klass.new

      assert_nil view_a.template_file
      assert_nil view_a.partial_file('legal', app_a)
      assert_raises TypeError do
        view_a.render
      end
      assert_equal "", view_a.context.partial('legal', '', app_a)

      # B's approved footer and nested fragment remain usable.
      assert_template_state view_b, app_b, "B footer\n{{> legal}}\n", "B legal\n", "B footer\nB legal\n"
    end
  end

  private

  def with_app_templates(only: nil)
    Dir.mktmpdir('mustache-app-roots') do |root|
      app_a = File.join(root, 'A')
      app_b = File.join(root, 'B')
      FileUtils.mkdir_p([app_a, app_b])

      unless only == 'A'
        File.write(File.join(app_b, 'footer.mustache'), "B footer\n{{> legal}}\n")
        File.write(File.join(app_b, 'legal.mustache'), "B legal\n")
      end

      unless only == 'B'
        File.write(File.join(app_a, 'footer.mustache'), "A footer\n{{> legal}}\n")
        File.write(File.join(app_a, 'legal.mustache'), "A legal\n")
      end

      yield root, app_a, app_b
    end
  end

  def assert_template_state(view, app, footer, legal, body)
    assert_equal File.join(app, 'footer.mustache'), view.template.template_file
    assert_equal app, view.template.template_root
    assert_equal footer, view.template.source
    assert_equal File.join(app, 'legal.mustache'), view.partial_file('legal', app)
    assert_equal body, view.render
    assert_equal legal, partial_template(view, app, legal).source
  end

  def partial_template(view, root, source)
    cache = view.context.instance_variable_get(:@partial_template_cache)
    cache[[root, File.join(root, 'legal.mustache'), source]]
  end
end

class InnerThing < Mustache
  def partial(p) self.class end
  def name;      self.class end
end

class OuterThing < Mustache
  def inner
    InnerThing.new
  end

  def partial(p) self.class end
  def name;      self.class end
end

class MiddleThing < Mustache
  def partial(name) "{{#{name}}}" end
  def some_partial; "ok" end
end
