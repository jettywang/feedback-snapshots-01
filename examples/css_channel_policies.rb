# frozen_string_literal: true

#
# Acceptance walkthrough for per-channel CSS approval policies (task FB-20261205-WORK-58489).
#
# Run from the repository root with the pinned feedback bundle:
#
#   .feedback/bundle-env exec ruby -Ilib examples/css_channel_policies.rb
#
# The script exercises both style entries with colors, fonts and a
# multi-component normal shorthand, then narrows the report-editor channel and
# re-reads the actual `style` attributes and the standalone CSS result. It
# raises (and exits non-zero) if any acceptance invariant fails.
#

require "loofah"
require "loofah/helpers"

failures = []

def check(description, condition)
  puts "#{condition ? "PASS" : "FAIL"}  #{description}"
  raise "acceptance check failed: #{description}" unless condition
end

palette = %w[#1f6feb #da3633 #2da44e #bf8700 #24292f #ffffff #d0d7de]

# Theme maintenance channel: a saved CSS declaration field allowing a set of
# column colors, approved font families and the border shorthand.
theme_policy = Loofah::CSS::Policy.new(
  properties: %w[color background-color border-color font-family font border],
  values: {
    "color" => palette,
    "background-color" => palette,
    "border-color" => palette,
    "font-family" => [/\A[A-Za-z][\w -]*\z/, /\A'[^']+'\z/, /\A"[^"]+"\z/],
    "font" => ["italic", "normal", /\A\d{3}\z/, /\A\d+px\z/, /\A\d+(\.\d+)?\z/, "Georgia", "serif"],
    "border" => [1..24, "solid", *palette],
  },
)

# Report editor body channel, first scope: a few inline typography items plus
# the single ink color approved for body text.
editor_wide = Loofah::CSS::Policy.new(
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

# Narrowed editor scope: keyword-only typography, no color or shorthand.
editor_narrow = Loofah::CSS::Policy.new(
  properties: %w[font-weight font-style text-decoration],
  values: {
    "font-weight" => %w[normal bold],
    "font-style" => %w[normal italic],
    "text-decoration" => %w[none underline],
  },
)

style_bundle = [
  "color:#1f6feb",
  "background-color:#ffffff",
  "font-family:Georgia, 'Times New Roman', serif",
  "font-weight:700",
  "font-style:italic",
  "text-decoration:underline",
  "font:italic 700 14px/1.5 Georgia, serif",
  "border:1px solid #1f6feb",
].join(";") + ";"

report_html = <<~HTML
  <article>
    <h2>季度报告</h2>
    <p class="lead" style="font-family:Georgia, 'Times New Roman', serif; font-weight:700; font-style:italic; text-decoration:underline; color:#24292f;">
      本期 <strong>安全</strong> 指标平稳。
    </p>
    <span class="stamp" style="font:italic 700 14px/1.5 Georgia, serif;">已复核</span>
    <div class="column" style="color:#1f6feb; background-color:#ffffff; border:1px solid #1f6feb;">
      栏目提示：请核对配色。
    </div>
    <p>普通正文 <a href="/report/1">报告链接</a> 保持可用。</p>
  </article>
HTML

publish_body = lambda do |html, policy|
  Loofah.html5_fragment(html).tap do |fragment|
    fragment.scrub!(Loofah::Scrubbers::Strip.new(css_policy: policy))
  end
end

reread_styles = lambda do |html_string|
  fragment = Loofah.html5_fragment(html_string)
  %w[p.lead span.stamp div.column].to_h do |selector|
    node = fragment.at_css(selector)
    [selector, node&.[]("style")]
  end
end

puts "== Channel 1: standalone CSS helper (theme) =="
theme_round_one = Loofah::Helpers.sanitize_css(style_bundle, theme_policy)
puts theme_round_one
check("theme keeps palette color", theme_round_one.include?("color:#1f6feb;"))
check("theme keeps approved background", theme_round_one.include?("background-color:#ffffff;"))
check("theme keeps font family", theme_round_one.include?("font-family:Georgia, 'Times New Roman', serif;"))
check("theme keeps multi-component font shorthand", theme_round_one.include?("font:italic 700 14px/1.5 Georgia, serif;"))
check("theme keeps multi-component border shorthand", theme_round_one.include?("border:1px solid #1f6feb;"))
check("theme drops unapproved font-weight longhand", !theme_round_one.include?("font-weight"))
check("theme CSS is stable on reprocessing", Loofah::Helpers.sanitize_css(theme_round_one, theme_policy) == theme_round_one)

puts
puts "== Channel 2: HTML node cleanup (report body), wide scope =="
body_wide = publish_body.call(report_html, editor_wide)
wide_styles = reread_styles.call(body_wide.to_s)
wide_styles.each { |selector, style| puts "  #{selector} => #{style.inspect}" }
check("body lead keeps approved typography and ink color",
  wide_styles["p.lead"] ==
    "font-family:Georgia, 'Times New Roman', serif;font-weight:700;font-style:italic;text-decoration:underline;color:#24292f;")
check("body stamp keeps the multi-component font shorthand",
  wide_styles["span.stamp"] == "font:italic 700 14px/1.5 Georgia, serif;")
check("body column color/layout outside scope loses its style", wide_styles["div.column"].nil?)
check("body text is preserved", body_wide.text.include?("季度报告") && body_wide.text.include?("本期") &&
  body_wide.text.include?("指标平稳") && body_wide.text.include?("报告链接"))
check("safe link survives", body_wide.at_css("a[href='/report/1']")&.text == "报告链接")

wide_draft_html = body_wide.to_s
body_wide_again = publish_body.call(wide_draft_html, editor_wide)
check("already-cleaned draft is stable on reprocessing",
  reread_styles.call(body_wide_again.to_s) == wide_styles)

puts
puts "== Narrow the body channel and republish =="
body_narrow = publish_body.call(report_html, editor_narrow)
narrow_styles = reread_styles.call(body_narrow.to_s)
narrow_styles.each { |selector, style| puts "  #{selector} => #{style.inspect}" }
check("narrowed body keeps only keyword font-style/text-decoration",
  narrow_styles["p.lead"] == "font-style:italic;text-decoration:underline;")
check("narrowed body drops the font shorthand element style", narrow_styles["span.stamp"].nil?)
check("narrowed body drops the column style", narrow_styles["div.column"].nil?)
check("narrowed body text equals wide body text", body_narrow.text == body_wide.text)

narrow_from_draft = publish_body.call(wide_draft_html, editor_narrow)
check("narrowed publish from cleaned draft matches direct narrowing",
  reread_styles.call(narrow_from_draft.to_s) == narrow_styles)

theme_round_two = Loofah::Helpers.sanitize_css(style_bundle, theme_policy)
check("the other channel (theme) output is unchanged by body narrowing", theme_round_two == theme_round_one)

puts
puts "== Default safety still enforces the baseline rules =="
permissive = Loofah::CSS::Policy.new(
  properties: %w[color cursor position],
  values: { "color" => [/.*/], "cursor" => [/.*/], "position" => [/.*/] },
)
check("policy cannot admit a url() color", Loofah::Helpers.sanitize_css("color:url(javascript:alert(1))", permissive).empty?)
check("policy cannot admit a url() cursor", Loofah::Helpers.sanitize_css("cursor:url(http://example.com/x.png),auto", permissive).empty?)
check("policy cannot admit an unknown function", Loofah::Helpers.sanitize_css("color:haxor(1)", permissive).empty?)
check("policy cannot add a default-disallowed property", Loofah::Helpers.sanitize_css("position:fixed", permissive).empty?)
check("default rules unchanged without a policy", Loofah::Helpers.sanitize_css("color:red; background-image:url(x)") == "color:red;")

puts
puts "All acceptance walkthrough checks passed."
