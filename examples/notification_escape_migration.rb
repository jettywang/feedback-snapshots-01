# Migration rehearsal for Mustache notification escaping conventions.
#
# Run from the repository root:
#
#   .feedback/bundle-env exec ruby -Ilib examples/notification_escape_migration.rb
#
# It renders one business template under both switchable policies, keeps a
# second notification on the legacy policy, rolls the upgraded one back,
# and verifies that the compiled template cache is reused throughout. The
# template itself is plain Mustache and is never rewritten.
require 'mustache/notification'

TEMPLATE_PATH = File.expand_path('../test/fixtures/notifications/business_notification.mustache', __dir__)
FOOTER_PATH = File.expand_path('../test/fixtures/notifications/footer.mustache', __dir__)
template = File.read(TEMPLATE_PATH)
footer = File.read(FOOTER_PATH)

# Two inputs carry exactly the same visible text; only their value source
# differs. Provenance, not the tag text, decides the rendering.
shared_label = '<b>same label</b>'
data = {
  :layout_slot => shared_label,
  :report_slot => shared_label,
  :title => 'Hi <there>',
  :inherited_text => '<i>legacy data, source unknown</i>',
  :footer_note => 'foot & co'
}
sources = {
  :layout_slot => :layout,
  :report_slot => :report,
  :title => :report,
  :inherited_text => :unknown,
  :footer_note => :report
}

registry = Mustache::Notification::LayoutRegistry.new
registry.register(:layout_slot, shared_label)

def banner(title)
  puts "\n== #{title} =="
end

# One renderer per notification, so policies can be switched independently.
upgraded = Mustache::Notification::Renderer.new(:policy => :legacy, :registry => registry)
unchanged = Mustache::Notification::Renderer.new(:policy => :legacy, :registry => registry)

banner 'Initial mail under the legacy policy'
legacy_html = upgraded.render(template, data, :sources => sources, :partials => { :footer => footer })
puts legacy_html
puts "compiled cache size: #{upgraded.instance_variable_get(:@compiled_templates).size}"

banner 'Upgrade only the first notification; the second stays legacy'
upgraded.policy = :strict
strict_html = upgraded.render(template, data, :sources => sources, :partials => { :footer => footer })
other_html = unchanged.render(template, data, :sources => sources, :partials => { :footer => footer })
puts strict_html
puts "effective policy (upgraded): #{upgraded.policy}"
puts "effective policy (unchanged): #{unchanged.policy}"
puts "report visible as text? #{strict_html.include?('&lt;b&gt;same label&lt;/b&gt;')}"
puts "layout keeps markup?      #{strict_html.include?('<div class="layout"><b>same label</b></div>')}"
puts "second notification still raw? #{other_html.include?('<p><b>same label</b></p>')}"
puts "compiled cache size: #{upgraded.instance_variable_get(:@compiled_templates).size} (reused, no recompile)"

banner 'Roll back the first notification and reuse the cached template'
upgraded.policy = :legacy
rolled_back_html = upgraded.render(template, data, :sources => sources, :partials => { :footer => footer })
puts rolled_back_html
puts "rollback restores original output? #{rolled_back_html == legacy_html}"
puts "compiled cache size: #{upgraded.instance_variable_get(:@compiled_templates).size}"

banner 'Extended entry: internal preview still shows the original content'
upgraded.policy = :strict
preview = upgraded.render_preview(template, data, :sources => sources, :partials => { :footer => footer })
puts "preview html matches normal entry? #{preview.html == strict_html}"
puts "raw report value still visible internally: #{preview.raw_values[:report_slot].inspect}"
puts "raw inherited value still visible internally: #{preview.raw_values[:inherited_text].inspect}"
puts "recorded provenance: #{preview.sources.inspect}"
