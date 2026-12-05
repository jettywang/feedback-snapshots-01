# frozen_string_literal: true

# Standalone generator for the structure / visible-text comparison table.
#
#   .feedback/bundle-env exec ruby -Ilib test/regression/print_comparison.rb
#
# Builds the page from the independent tree model, runs all three processing
# paths (HTML4/HTML5 document, HTML4/HTML5 fragment, order-reversed cleaning
# double), audits every route against the expected manifest, prints the real
# DOM path / accessible text / expected-position table, and writes the full
# Markdown report to tmp/knowledge-summary/structure-text-positions.md.
require_relative "../support/knowledge_summary/tree_model"
require_relative "../support/knowledge_summary/auditor"
require_relative "../support/knowledge_summary/cleaners"
require_relative "../support/knowledge_summary/pipeline"

def main
  manifest = KnowledgeSummary::TreeModel.manifest
  routes = KnowledgeSummary::Pipeline.build_routes
  audits = routes.map { |route| KnowledgeSummary::Audit.new(route.name, route.root, manifest) }

  failed = audits.reject(&:ok?)
  puts KnowledgeSummary::Report.render_console(audits)

  report_path = File.expand_path("../../tmp/knowledge-summary/structure-text-positions.md", __dir__)
  KnowledgeSummary::Report.write_markdown!(audits, manifest, report_path)
  puts "\n[report] #{report_path}"

  if failed.any?
    warn "联动审计失败路由: #{failed.map(&:route).join(", ")}"
    failed.each { |audit| audit.issues.each { |issue| warn "  - #{issue}" } }
    exit 1
  end

  puts "[ok] #{audits.size} 条路由全部通过结构-可见文本联动对照（#{manifest.segments.size} 个片段/路由）"
end

main if __FILE__ == $PROGRAM_NAME
