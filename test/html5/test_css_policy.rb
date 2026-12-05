# frozen_string_literal: true

require "helper"

class UnitHTML5CSSPolicy < Loofah::TestCase
  include Loofah

  def policy(**options)
    Loofah::CSS::Policy.new(**options)
  end

  describe Loofah::CSS::Policy do
    describe "construction and coercion" do
      it "defaults to no property or value narrowing" do
        instance = policy
        assert_nil(instance.properties)
        assert_equal({}, instance.values)
      end

      it "normalizes property names to a downcased frozen set" do
        instance = policy(properties: ["Color", :"FONT-WEIGHT", "background-color"])
        assert_equal(Set.new(%w[color font-weight background-color]), instance.properties)
        assert_predicate(instance.properties, :frozen?)
      end

      it "accepts allowed_properties and allowed_values aliases" do
        instance = Loofah::CSS::Policy.new(
          allowed_properties: ["color"],
          allowed_values: { "Color" => ["#1F6FEB"] },
        )
        assert_equal(Set.new(["color"]), instance.properties)
        assert_equal({ "color" => ["#1f6feb"].freeze }, instance.values)
      end

      it "freezes the policy and its normalized rules" do
        matchers = ["Red", /red/]
        instance = policy(properties: ["color"], values: { "color" => matchers })
        assert_predicate(instance, :frozen?)
        assert_predicate(instance.values["color"], :frozen?)
        matchers << "blue"
        assert_equal(2, instance.values["color"].length)
      end

      it "coerces nil, a Policy, and a Hash" do
        assert_nil(Loofah::CSS::Policy.coerce(nil))
        instance = policy(properties: ["color"])
        assert_same(instance, Loofah::CSS::Policy.coerce(instance))
        coerced = Loofah::CSS::Policy.coerce({ "properties" => ["color"], "values" => { "color" => ["red"] } })
        assert_instance_of(Loofah::CSS::Policy, coerced)
        assert(coerced.allows_property?("COLOR"))
      end

      it "rejects unsupported matcher types" do
        assert_raises(ArgumentError) { policy(values: { "color" => [Object.new] }) }
        assert_raises(ArgumentError) { policy(values: "red") }
        assert_raises(ArgumentError) { Loofah::CSS::Policy.coerce(Object.new) }
      end
    end

    describe "#allows_property?" do
      it "gates by the approved property set" do
        instance = policy(properties: %w[color font-weight])
        assert(instance.allows_property?("color"))
        assert(instance.allows_property?("FONT-WEIGHT"))
        refute(instance.allows_property?("position"))
      end

      it "allows every default property when no property set is given" do
        instance = policy(values: { "color" => ["red"] })
        assert(instance.allows_property?("color"))
        assert(instance.allows_property?("cursor"))
      end

      it "fails closed for an empty property set" do
        instance = policy(properties: [])
        refute(instance.allows_property?("color"))
      end
    end

    describe "#allows_values?" do
      def parsed_property(css)
        Crass.parse_properties(css).first
      end

      it "accepts exact string tokens case-insensitively" do
        instance = policy(values: { "color" => %w[#1f6feb red] })
        assert(instance.allows_values?("color", parsed_property("color:#1F6FEB")))
        assert(instance.allows_values?("color", parsed_property("color:RED")))
        refute(instance.allows_values?("color", parsed_property("color:#da3633")))
      end

      it "matches regexp ranges against token text" do
        instance = policy(values: { "font-weight" => [/\A(?:normal|bold|[1-9]00)\z/] })
        assert(instance.allows_values?("font-weight", parsed_property("font-weight:700")))
        assert(instance.allows_values?("font-weight", parsed_property("font-weight:bold")))
        refute(instance.allows_values?("font-weight", parsed_property("font-weight:999")))
      end

      it "matches numeric ranges against numbers and dimensions" do
        weights = policy(values: { "font-weight" => [400..700] })
        assert(weights.allows_values?("font-weight", parsed_property("font-weight:600")))
        refute(weights.allows_values?("font-weight", parsed_property("font-weight:900")))

        widths = policy(values: { "width" => [1..24] })
        assert(widths.allows_values?("width", parsed_property("width:12px")))
        refute(widths.allows_values?("width", parsed_property("width:48px")))
      end

      it "checks every component of a multi-component shorthand" do
        instance = policy(values: { "border" => [1..24, "solid", "#d0d7de"] })
        assert(instance.allows_values?("border", parsed_property("border:1px solid #d0d7de")))
        refute(instance.allows_values?("border", parsed_property("border:1px solid #evil")))
        refute(instance.allows_values?("border", parsed_property("border:99px solid #d0d7de")))
      end

      it "ignores whitespace and punctuation separators in shorthands" do
        instance = policy(values: {
          "font" => ["italic", /\A\d{3}\z/, /\A\d+px\z/, /\A\d+(\.\d+)?\z/, "Georgia", "serif"],
        })
        node = parsed_property("font: italic 700 14px/1.5 Georgia, serif")
        assert(instance.allows_values?("font", node))
      end

      it "does not constrain properties without a value rule" do
        instance = policy(properties: %w[color])
        assert(instance.allows_values?("color", parsed_property("color:blurple")))
      end
    end
  end

  describe ".scrub_css with a policy" do
    it "leaves default behavior unchanged without a policy" do
      assert_equal("color:blurple;", Loofah::HTML5::Scrub.scrub_css("color:blurple"))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("background-color:blurple"))
    end

    it "keeps approved properties and drops unapproved ones" do
      instance = policy(properties: ["color"], values: { "color" => %w[red #1f6feb] })
      assert_equal("color:red;", Loofah::HTML5::Scrub.scrub_css("color:red", instance))
      assert_equal("color:#1f6feb;", Loofah::HTML5::Scrub.scrub_css("color:#1f6feb", instance))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("font-weight:bold", instance))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("color:#da3633", instance))
    end

    it "preserves the engine's normalized output casing for hash colors" do
      instance = policy(values: { "color" => ["#1f6feb"] })
      assert_equal("color:#1F6FEB;", Loofah::HTML5::Scrub.scrub_css("color:#1F6FEB", instance))
    end

    it "applies value ranges to multi-component normal shorthands" do
      border_policy = policy(values: { "border" => [1..24, "solid", "#d0d7de"] })
      assert_equal(
        "border:1px solid #d0d7de;",
        Loofah::HTML5::Scrub.scrub_css("border:1px solid #d0d7de", border_policy),
      )
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("border:1px solid #evil", border_policy))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("border:99px solid #d0d7de", border_policy))

      font_policy = policy(values: {
        "font" => ["italic", /\A\d{3}\z/, /\A\d+px\z/, /\A\d+(\.\d+)?\z/, "Georgia", "serif"],
      })
      assert_equal(
        "font:italic 700 14px/1.5 Georgia, serif;",
        Loofah::HTML5::Scrub.scrub_css("font: italic 700 14px/1.5 Georgia, serif", font_policy),
      )
    end

    it "still runs the default token and generated-result validation" do
      catch_all = policy(
        properties: %w[color cursor position],
        values: { "color" => [/.*/], "cursor" => [/.*/], "position" => [/.*/] },
      )
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("color:url(javascript:alert(1))", catch_all))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("cursor:url(http://example.com/x.png),auto", catch_all))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("color:haxor(1)", catch_all))
      assert_equal("", Loofah::HTML5::Scrub.scrub_css("position:fixed", catch_all))
      assert_equal(
        "",
        Loofah::HTML5::Scrub.scrub_css("cursor:url/(a)*/(http://example.com/x.png),auto", catch_all),
      )
    end

    it "keeps the rest of a declaration after the default scrubber drops an unsafe token" do
      instance = policy(properties: ["color"], values: { "color" => ["red"] })
      assert_equal("color:red;", Loofah::HTML5::Scrub.scrub_css("color:red haxxor-fun(1)", instance))
    end

    it "accepts a Hash policy and keyword options" do
      hash_policy = { properties: ["color"], values: { "color" => ["#1f6feb"] } }
      assert_equal("color:#1f6feb;", Loofah::HTML5::Scrub.scrub_css("color:#1f6feb; color:red;", hash_policy))
      assert_equal(
        "color:#1f6feb;",
        Loofah::HTML5::Scrub.scrub_css("color:#1f6feb; color:red;", properties: ["color"], values: { "color" => ["#1f6feb"] }),
      )
    end

    it "is idempotent when reprocessing its own output with the same policy" do
      instance = policy(properties: %w[color border], values: {
        "color" => ["#1f6feb", "#ffffff"],
        "border" => [/\A\d+px\z/, "solid", "#1f6feb"],
      })
      input = "color:#1f6feb;background-color:#ffffff;border:1px solid #1f6feb;"
      once = Loofah::HTML5::Scrub.scrub_css(input, instance)
      assert_equal(once, Loofah::HTML5::Scrub.scrub_css(once, instance))
    end

    it "does not share state between channels or change the default rules" do
      theme = policy(properties: ["color"], values: { "color" => ["#1f6feb"] })
      editor = policy(properties: ["font-weight"], values: { "font-weight" => %w[bold] })

      assert_equal("color:#1f6feb;", Loofah::HTML5::Scrub.scrub_css("color:#1f6feb", theme))
      assert_equal("font-weight:bold;", Loofah::HTML5::Scrub.scrub_css("font-weight:bold", editor))
      assert_equal("color:#1f6feb;", Loofah::HTML5::Scrub.scrub_css("color:#1f6feb", theme))
      assert_equal("color:blurple;", Loofah::HTML5::Scrub.scrub_css("color:blurple"))
    end
  end

  describe ".scrub_css_attribute" do
    it "applies the policy to the node style attribute and removes a fully dropped style" do
      fragment = Loofah.html5_fragment('<p style="color:#1f6feb; font-weight:700;">x</p>')
      node = fragment.at_css("p")
      instance = policy(properties: ["color"], values: { "color" => ["#da3633"] })

      Loofah::HTML5::Scrub.scrub_css_attribute(node, instance)

      assert_nil(node["style"])
    end

    it "retains approved declarations on the attribute node" do
      fragment = Loofah.html5_fragment('<p style="color:#1f6feb; font-weight:700;">x</p>')
      node = fragment.at_css("p")
      instance = policy(properties: %w[color font-weight], values: {
        "color" => ["#1f6feb"],
        "font-weight" => %w[700],
      })

      Loofah::HTML5::Scrub.scrub_css_attribute(node, instance)

      assert_equal("color:#1f6feb;font-weight:700;", node["style"])
    end
  end

  describe "Loofah::Helpers.sanitize_css" do
    it "forwards a policy through Loofah::Helpers.sanitize_css" do
      instance = policy(properties: ["color"], values: { "color" => ["#1f6feb"] })
      assert_equal("color:#1f6feb;", Loofah::Helpers.sanitize_css("color:#1f6feb; color:red;", instance))
      assert_equal(
        "color:#1f6feb;",
        Loofah::Helpers.sanitize_css("color:#1f6feb; color:red;", { properties: ["color"], values: { "color" => ["#1f6feb"] } }),
      )
    end

    it "forwards a policy through the ActionView SafeListSanitizer wrapper" do
      instance = policy(properties: ["color"], values: { "color" => ["red"] })
      sanitizer = Loofah::Helpers::ActionView::SafeListSanitizer.new
      assert_equal("color:red;", sanitizer.sanitize_css("color:red; color:blue;", instance))
    end
  end
end
