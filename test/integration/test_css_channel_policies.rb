# frozen_string_literal: true

require "helper"

#
#  Acceptance scenario for the per-channel CSS approval policies:
#
#  * the report editor body goes through the HTML node cleanup path
#    (+Loofah::HTML5::Scrub.scrub_attributes+ via +:strip+);
#  * the theme maintenance page goes through the standalone CSS helper
#    (+Loofah::Helpers.sanitize_css+ -> +Loofah::HTML5::Scrub.scrub_css+).
#
#  Both channels receive colors, fonts and a multi-component normal shorthand.
#  Narrowing the body channel on a later publish must not change the theme
#  channel's output, the body text, or the stability of reprocessing an
#  already-cleaned draft.
#
class IntegrationTestCSSChannelPolicies < Loofah::TestCase
  THEME_PALETTE = %w[
    #1f6feb
    #da3633
    #2da44e
    #bf8700
    #24292f
    #ffffff
    #d0d7de
  ].freeze

  STYLE_BUNDLE = [
    "color:#1f6feb",
    "background-color:#ffffff",
    "font-family:Georgia, 'Times New Roman', serif",
    "font-weight:700",
    "font-style:italic",
    "text-decoration:underline",
    "font:italic 700 14px/1.5 Georgia, serif",
    "border:1px solid #1f6feb",
  ].join(";") + ";"

  LEAD_STYLE = (
    "font-family:Georgia, 'Times New Roman', serif; " \
      "font-weight:700; font-style:italic; " \
      "text-decoration:underline; color:#24292f;"
  ).freeze

  REPORT_HTML = <<~HTML
    <article>
      <h2>季度报告</h2>
      <p class="lead" style="#{LEAD_STYLE}">
        本期 <strong>安全</strong> 指标平稳。
      </p>
      <span class="stamp" style="font:italic 700 14px/1.5 Georgia, serif;">已复核</span>
      <div class="column" style="color:#1f6feb; background-color:#ffffff; border:1px solid #1f6feb;">
        栏目提示：请核对配色。
      </div>
      <p>普通正文 <a href="/report/1">报告链接</a> 保持可用。</p>
    </article>
  HTML

  def theme_policy
    Loofah::CSS::Policy.new(
      properties: %w[color background-color border-color font-family font border],
      values: {
        "color" => THEME_PALETTE,
        "background-color" => THEME_PALETTE,
        "border-color" => THEME_PALETTE,
        "font-family" => [/\A[A-Za-z][\w -]*\z/, /\A'[^']+'\z/, /\A"[^"]+"\z/],
        "font" => ["italic", "normal", /\A\d{3}\z/, /\A\d+px\z/, /\A\d+(\.\d+)?\z/, "Georgia", "serif"],
        "border" => [1..24, "solid", *THEME_PALETTE],
      },
    )
  end

  # The editor's first approved scope: a few inline typography items plus the
  # single ink color used by body text.
  def editor_policy_wide
    Loofah::CSS::Policy.new(
      properties: %w[font-family font-weight font-style text-decoration font color],
      values: {
        "font-family" => [/\A[A-Za-z][\w -]*\z/, /\A'[^']+'\z/, /\A"[^"]+"\z/],
        "font-weight" => %w[normal bold 400 700],
        "font-style" => %w[normal italic],
        "text-decoration" => %w[none underline],
        "font" => ["italic", "normal", /\A\d{3}\z/, /\A\d+px\z/, /\A\d+(\.\d+)?\z/, "Georgia", "serif"],
        "color" => %w[#24292f],
      },
    )
  end

  # The narrowed editor scope: only three keyword-only typography items.
  def editor_policy_narrow
    Loofah::CSS::Policy.new(
      properties: %w[font-weight font-style text-decoration],
      values: {
        "font-weight" => %w[normal bold],
        "font-style" => %w[normal italic],
        "text-decoration" => %w[none underline],
      },
    )
  end

  def publish_body(html, policy, fragment_class)
    fragment_class.parse(html).tap do |fragment|
      fragment.scrub!(Loofah::Scrubbers::Strip.new(css_policy: policy))
    end
  end

  def reread_styles(serialized_html, fragment_class)
    fragment = fragment_class.parse(serialized_html)
    %w[p.lead span.stamp div.column].to_h do |selector|
      node = fragment.at_css(selector)
      [selector, node&.[]("style")]
    end
  end

  describe "the standalone CSS helper channel (theme maintenance)" do
    it "keeps the approved colors, fonts and multi-component shorthand" do
      result = Loofah::Helpers.sanitize_css(STYLE_BUNDLE, theme_policy)

      assert_equal(
        "color:#1f6feb;" \
          "background-color:#ffffff;" \
          "font-family:Georgia, 'Times New Roman', serif;" \
          "font:italic 700 14px/1.5 Georgia, serif;" \
          "border:1px solid #1f6feb;",
        result,
      )
      assert_includes(result, "border:1px solid #1f6feb;")
      assert_includes(result, "font-family:Georgia, 'Times New Roman', serif;")
    end

    it "is stable when the generated CSS is processed again with the same policy" do
      once = Loofah::Helpers.sanitize_css(STYLE_BUNDLE, theme_policy)
      twice = Loofah::Helpers.sanitize_css(once, theme_policy)
      assert_equal(once, twice)
    end

    it "can be modified independently of the body channel" do
      extended = Loofah::CSS::Policy.new(
        properties: %w[color],
        values: { "color" => [*THEME_PALETTE, "#8957e5"] },
      )
      assert_equal("color:#8957e5;", Loofah::Helpers.sanitize_css("color:#8957e5", extended))
      assert_equal("", Loofah::Helpers.sanitize_css("color:#8957e5", theme_policy))
    end

    it "still applies the default CSS safety validation with a permissive policy" do
      permissive = Loofah::CSS::Policy.new(
        properties: %w[color cursor],
        values: { "color" => [/.*/], "cursor" => [/.*/] },
      )
      assert_equal("", Loofah::Helpers.sanitize_css("color:url(http://example.com/x.png)", permissive))
      assert_equal("", Loofah::Helpers.sanitize_css("cursor:url(http://example.com/x.png),auto", permissive))
    end
  end

  LOOFAH_HTML_DOCUMENT_FRAGMENT_CLASSES.each do |fragment_class|
    describe "the HTML node cleanup channel (report editor body) with #{fragment_class}" do
      it "round one: keeps the approved inline typography and rereads the actual style attributes" do
        cleaned = publish_body(REPORT_HTML, editor_policy_wide, fragment_class)
        styles = reread_styles(cleaned.to_s, fragment_class)

        assert_equal(
          "font-family:Georgia, 'Times New Roman', serif;" \
            "font-weight:700;" \
            "font-style:italic;" \
            "text-decoration:underline;" \
            "color:#24292f;",
          styles["p.lead"],
        )
        assert_equal("font:italic 700 14px/1.5 Georgia, serif;", styles["span.stamp"])
        # The column's palette color and layout shorthand are outside the
        # editor's approved property/value scope, so its style is gone.
        assert_nil(styles["div.column"])
      end

      it "preserves the report text, structure and safe links" do
        original = fragment_class.parse(REPORT_HTML)
        cleaned = publish_body(REPORT_HTML, editor_policy_wide, fragment_class)

        assert_equal(original.text, cleaned.text)
        assert_equal("季度报告", cleaned.at_css("h2").text)
        assert_includes(cleaned.at_css("p.lead").text, "本期")
        assert_includes(cleaned.at_css("p.lead").text, "安全")
        assert_includes(cleaned.at_css("p.lead").text, "指标平稳")
        assert_equal("已复核", cleaned.at_css("span.stamp").text)
        assert_includes(cleaned.at_css("div.column").text, "栏目提示")
        link = cleaned.at_css("a[href='/report/1']")
        refute_nil(link)
        assert_equal("报告链接", link.text)
      end

      it "round two: narrowing the body channel drops the revoked scope and leaves text intact" do
        wide = publish_body(REPORT_HTML, editor_policy_wide, fragment_class)
        narrow = publish_body(REPORT_HTML, editor_policy_narrow, fragment_class)
        narrow_styles = reread_styles(narrow.to_s, fragment_class)
        wide_styles = reread_styles(wide.to_s, fragment_class)

        assert_equal("font-style:italic;text-decoration:underline;", narrow_styles["p.lead"])
        assert_nil(narrow_styles["span.stamp"])
        assert_nil(narrow_styles["div.column"])

        # Only style attributes changed; the body words are untouched.
        assert_equal(wide.text, narrow.text)

        # The theme channel keeps producing its own approved output while the
        # body policy is narrowed.
        theme_after_narrowing = Loofah::Helpers.sanitize_css(STYLE_BUNDLE, theme_policy)
        theme_first = Loofah::Helpers.sanitize_css(STYLE_BUNDLE, theme_policy)
        assert_equal(theme_first, theme_after_narrowing)
        assert_equal(wide_styles.length, 3)
      end

      it "continues generation from an already-cleaned draft and stays stable on reprocessing" do
        wide_cleaned = publish_body(REPORT_HTML, editor_policy_wide, fragment_class)
        draft_html = wide_cleaned.to_s

        # Reprocessing the cleaned draft with the same wide policy is stable.
        wide_again = publish_body(draft_html, editor_policy_wide, fragment_class)
        assert_equal(
          reread_styles(draft_html, fragment_class),
          reread_styles(wide_again.to_s, fragment_class),
        )

        # The narrowed publish can start from the cleaned draft and reaches the
        # same result as narrowing the original submission directly.
        narrowed_from_draft = publish_body(draft_html, editor_policy_narrow, fragment_class)
        narrowed_direct = publish_body(REPORT_HTML, editor_policy_narrow, fragment_class)
        assert_equal(
          reread_styles(narrowed_direct.to_s, fragment_class),
          reread_styles(narrowed_from_draft.to_s, fragment_class),
        )
        assert_equal(narrowed_direct.text, narrowed_from_draft.text)
      end

      it "accepts the policy through the symbol scrubber options" do
        fragment = fragment_class.parse('<p style="color:#24292f; font-weight:700; font-style:italic;">x</p>')
        fragment.scrub!(:strip, css_policy: editor_policy_narrow)
        reread = fragment_class.parse(fragment.to_s)
        assert_equal("font-style:italic;", reread.at_css("p")["style"])
      end
    end
  end
end
