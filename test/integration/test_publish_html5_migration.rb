# frozen_string_literal: true

require "helper"

# Regression for the document service's migration of already-cleaned pages and
# standalone fragments from the current HTML4 entry (`Loofah.document` /
# `Loofah.fragment`, aliases of the HTML4 parsers) to the candidate HTML5 entry
# (`Loofah.html5_document` / `Loofah.html5_fragment`, libgumbo).
#
# Every fixture is replayed through the real release pipeline:
#
#   local fixture file
#     -> parse with the entry under test (current HTML4 or candidate HTML5)
#     -> Loofah's existing public cleaning strategy (`scrub!(:strip)`, the
#        HTML5lib safelist with attribute scrubbing)
#     -> the publishing service's own internal-field redaction
#        (the designated ordinary text attribute `data-internal-ref`)
#     -> serialize the actual published bytes (`to_html` / fragment `to_s`)
#     -> publish re-read: parse those bytes again, with the same entry and with
#        the other entry to expose cross-parser tree-construction drift
#
# The assertions compare the semantic block that owns the table-adjacent note
# (its ancestor chain), the retained attribute surface, the inline text, and
# the re-read tree -- never only the serialized attribute list.
#
# The human-readable replay matrix and the approval reuse rule are documented in
# docs/html5-publish-migration-regression.md.
module PublishMigration
  FIXTURE_DIR = File.expand_path("../assets/publishing", __dir__)
  INTERNAL_ATTRIBUTE = "data-internal-ref"
  INTERNAL_VALUE = "INTERNAL-58483"
  NOTE_MARKER = "表格口径说明"

  CURRENT_ENTRY = :html4
  CANDIDATE_ENTRY = :html5
  ENTRIES = Loofah.html5_support? ? [CURRENT_ENTRY, CANDIDATE_ENTRY] : [CURRENT_ENTRY]

  # The four local artifacts used by the regression.
  #
  # `current_path` / `candidate_path` are the note's ancestor signatures after
  # serialize + same-entry publish re-read. For the table-context documents the
  # paths intentionally differ: the HTML4 parser keeps the note paragraph as a
  # child of <table>, while the HTML5 parser foster-parents it before the table.
  SCENARIOS = [
    {
      id: "page",
      kind: :document,
      fixture: "publication_page.html",
      container: "main.publication-page",
      href: "https://docs.example.com/loofah-migration/table-policy",
      link_title: "表格口径文档",
      note_inline: "同步与订阅栏目不可直接相加",
      lede_inline: "12 个栏目",
      current_path: ["html", "body", "main.publication-page", "table.metrics", "p.table-note"],
      candidate_path: ["html", "body", "main.publication-page", "p.table-note"]
    },
    {
      id: "fragment",
      kind: :fragment,
      fixture: "publication_fragment.html",
      container: "section.publication-fragment",
      href: "https://docs.example.com/loofah-migration/fragment-policy",
      link_title: "片段发布口径",
      note_inline: "说明随表格上下文改变归属",
      lede_inline: "3 个表格",
      current_path: ["section.publication-fragment", "table.metrics", "p.table-note"],
      candidate_path: ["section.publication-fragment", "p.table-note"]
    },
    {
      id: "control-compact",
      kind: :fragment,
      fixture: "attribution_control_compact.html",
      container: "div.publication-control",
      href: "https://docs.example.com/loofah-migration/control",
      link_title: "对照口径",
      note_inline: "归属不随空白表现变化",
      lede_inline: "格式一致",
      current_path: ["div.publication-control", "p.table-note"],
      candidate_path: ["div.publication-control", "p.table-note"]
    },
    {
      id: "control-pretty",
      kind: :fragment,
      fixture: "attribution_control_pretty.html",
      container: "div.publication-control",
      href: "https://docs.example.com/loofah-migration/control",
      link_title: "对照口径",
      note_inline: "归属不随空白表现变化",
      lede_inline: "格式一致",
      current_path: ["div.publication-control", "p.table-note"],
      candidate_path: ["div.publication-control", "p.table-note"]
    }
  ].freeze

  # Service-side policy layer: the document service convention treats the
  # ordinary text attribute `data-internal-ref` as an internal field and removes
  # it from every published artifact. Loofah's public safelist intentionally
  # retains `data-*` attributes, so this redaction is the service's responsibility
  # and is applied identically under both parse entries.
  class InternalFieldRedactor < Loofah::Scrubber
    def initialize(attribute_name)
      super()
      @attribute_name = attribute_name
    end

    def scrub(node)
      node.remove_attribute(@attribute_name) if node.element? && node[@attribute_name]
      CONTINUE
    end
  end

  ReplayResult = Struct.new(
    :scenario_id,
    :entry,
    :parsed_note_path,
    :in_memory_note_path,
    :reread_note_path,
    :cross_reread_note_path,
    :internal_after_public_strip,
    :internal_in_serialized,
    :attribute_pairs,
    :outline,
    :note_text,
    :note_inline_text,
    :lede_inline_text,
    :serialized,
    keyword_init: true
  )

  module_function

  def fixture_path(scenario)
    File.join(FIXTURE_DIR, scenario[:fixture])
  end

  def read_fixture(scenario)
    File.read(fixture_path(scenario), encoding: "UTF-8")
  end

  # The two shipped entry points under comparison. `:html4` uses the same
  # shortcuts the service uses today (`Loofah.document` / `Loofah.fragment`),
  # which are aliases of the HTML4 parsers.
  def parse_entry(kind, entry, source)
    case [kind, entry]
    when [:document, :html4] then Loofah.document(source)
    when [:document, :html5] then Loofah.html5_document(source)
    when [:fragment, :html4] then Loofah.fragment(source)
    when [:fragment, :html5] then Loofah.html5_fragment(source)
    else raise ArgumentError, "unsupported kind/entry: #{kind.inspect}/#{entry.inspect}"
    end
  end

  def signature(node)
    class_name = node["class"]&.split&.first
    class_name ? "#{node.name}.#{class_name}" : node.name
  end

  def note_path(note)
    return nil unless note
    chain = []
    current = note
    while current&.element?
      chain << signature(current)
      current = current.parent
    end
    chain.reverse
  end

  def container_node(root, selector)
    root.at_css(selector)
  end

  def find_note(container)
    return nil unless container
    container.css(".table-note").find { |node| node.text.include?(NOTE_MARKER) }
  end

  # Per-node attribute surface in document order, as `[element signature, name,
  # value]` triples. The container itself is included so wrapper attributes are
  # part of the comparison.
  def attribute_pairs(container)
    return [] unless container
    nodes = [container] + container.css("*").to_a
    nodes.flat_map do |node|
      node.attribute_nodes.sort_by(&:name).map { |attribute| [signature(node), attribute.name, attribute.value] }
    end.sort
  end

  # Pre-order element outline (signatures only), which records where the note
  # block sits relative to the table without being sensitive to whitespace text.
  def outline(container)
    return [] unless container
    [signature(container)] + container.css("*").map { |node| signature(node) }
  end

  def normalize_text(text)
    text.to_s.gsub(/\s+/, " ").strip
  end

  # Whitespace-insensitive textual content: used when two artifacts differ only
  # in indentation/line breaks, so line-break whitespace inside CJK copy does
  # not masquerade as a content change.
  def canonical_text(text)
    normalize_text(text).gsub(/\s+/, "")
  end

  def replay(scenario, entry)
    replay_source(scenario, entry, read_fixture(scenario))
  end

  def replay_source(scenario, entry, source)
    parsed = parse_entry(scenario[:kind], entry, source)
    container = container_node(parsed, scenario[:container])
    parsed_note = find_note(container)

    # Stage 1: the existing public cleaning strategy. `:strip` runs Loofah's
    # HTML5lib safelist scrubber (allowed elements + attribute scrubbing).
    parsed.scrub!(:strip)
    note_after_public_clean = find_note(container)
    internal_after_public_strip = note_after_public_clean&.[](INTERNAL_ATTRIBUTE)

    # Stage 2: the service policy that marks the ordinary text attribute as an
    # internal field and removes it before publication.
    parsed.scrub!(InternalFieldRedactor.new(INTERNAL_ATTRIBUTE))
    in_memory_note_path = note_path(find_note(container))

    # Stage 3: the actual serialized published bytes.
    serialized = scenario[:kind] == :document ? parsed.to_html : parsed.to_s
    internal_in_serialized = serialized.include?(INTERNAL_ATTRIBUTE)

    # Stage 4: publish re-read with the same entry (the publisher reading its
    # own artifact back through the parser family it ships).
    reread = parse_entry(scenario[:kind], entry, serialized)
    reread_container = container_node(reread, scenario[:container])
    reread_note = find_note(reread_container)

    # Stage 5: cross-entry re-read, exposing what happens when bytes produced by
    # one parser family are interpreted by the other during migration.
    other_entry = entry == CURRENT_ENTRY ? CANDIDATE_ENTRY : CURRENT_ENTRY
    cross_reread = parse_entry(scenario[:kind], other_entry, serialized)
    cross_container = container_node(cross_reread, scenario[:container])
    cross_note = find_note(cross_container)

    ReplayResult.new(
      scenario_id: scenario[:id],
      entry: entry,
      parsed_note_path: note_path(parsed_note),
      in_memory_note_path: in_memory_note_path,
      reread_note_path: note_path(reread_note),
      cross_reread_note_path: note_path(cross_note),
      internal_after_public_strip: internal_after_public_strip,
      internal_in_serialized: internal_in_serialized,
      attribute_pairs: attribute_pairs(reread_container),
      outline: outline(reread_container),
      note_text: normalize_text(reread_note&.text),
      note_inline_text: reread_note&.at_css("strong")&.text,
      lede_inline_text: reread_container&.at_css(".lede strong")&.text,
      serialized: serialized
    )
  end

  # The insufficient check: only the retained attribute surface (and text) is
  # compared. The table-context documents pass this under both entries even
  # though the note block has moved.
  def attribute_only_equivalent?(current, candidate)
    current.attribute_pairs == candidate.attribute_pairs &&
      canonical_text(current.note_text) == canonical_text(candidate.note_text) &&
      current.note_inline_text == candidate.note_inline_text &&
      current.lede_inline_text == candidate.lede_inline_text
  end

  # The release admission check: the semantic block attribution and the element
  # outline must agree after the real serialize + re-read round trip, in addition
  # to the attribute/format surface.
  def structurally_equivalent?(current, candidate)
    attribute_only_equivalent?(current, candidate) &&
      current.reread_note_path == candidate.reread_note_path &&
      current.outline == candidate.outline
  end

  # Decision recorded for the old publish approval:
  #   :reuse_old_approval  -> the candidate entry reproduces the same published
  #                           structure and attribute surface, so the existing
  #                           approval remains applicable.
  #   :rereview_required    -> the note's owning block (or the attribute/format
  #                           surface) changes; the old approval cannot be
  #                           carried over and the layout needs re-review.
  def decision(current, candidate)
    structurally_equivalent?(current, candidate) ? :reuse_old_approval : :rereview_required
  end

  def report
    lines = +"Loofah HTML5 migration publish regression matrix\n"
    lines << "Nokogiri #{Nokogiri::VERSION}, HTML5/gumbo supported=#{Loofah.html5_support?}\n"
    SCENARIOS.each do |scenario|
      current = replay(scenario, CURRENT_ENTRY)
      candidate = replay(scenario, CANDIDATE_ENTRY)
      verdict = decision(current, candidate)
      lines << "\n[#{scenario[:id]}] #{scenario[:kind]} fixture=#{scenario[:fixture]}\n"
      lines << "  current   note after publish re-read: #{current.reread_note_path&.join(' > ')}\n"
      lines << "  candidate note after publish re-read: #{candidate.reread_note_path&.join(' > ')}\n"
      lines << "  current bytes re-read by HTML5      : #{current.cross_reread_note_path&.join(' > ')}\n"
      lines << "  candidate bytes re-read by HTML4    : #{candidate.cross_reread_note_path&.join(' > ')}\n"
      lines << "  attribute pairs identical: #{current.attribute_pairs == candidate.attribute_pairs}; " \
               "outline identical: #{current.outline == candidate.outline}\n"
      lines << "  internal field kept by public :strip=#{current.internal_after_public_strip.inspect}; " \
               "present in published bytes=#{current.internal_in_serialized}\n"
      lines << "  approval decision: #{verdict == :reuse_old_approval ? 'REUSE-OLD-APPROVAL' : 'REREVIEW-REQUIRED'}\n"
    end
    lines
  end
end

class PublishHtml5MigrationRegressionTest < Loofah::TestCase
  context "fixtures" do
    it "ships a local full page and a separately publishable fragment" do
      page = PublishMigration.read_fixture(PublishMigration::SCENARIOS.fetch(0))
      fragment = PublishMigration.read_fixture(PublishMigration::SCENARIOS.fetch(1))

      assert_match(/<!DOCTYPE html>/, page)
      assert_match(/<html[^>]*lang="zh-CN"/, page)
      assert_includes page, "<table class=\"metrics\">"
      assert_includes page, "表格口径说明"
      assert_includes page, "data-internal-ref=\"#{PublishMigration::INTERNAL_VALUE}\""
      assert_includes page, "<strong>同步与订阅栏目不可直接相加</strong>"

      refute_match(/<!DOCTYPE html>/, fragment)
      refute_match(/<html/, fragment)
      assert_includes fragment, "<section class=\"publication-fragment\">"
      assert_includes fragment, "<table class=\"metrics\">"
      assert_includes fragment, "表格口径说明"
      assert_includes fragment, "data-internal-ref=\"#{PublishMigration::INTERNAL_VALUE}\""
      assert_includes fragment, "<strong>说明随表格上下文改变归属</strong>"
    end

    it "keeps the whitespace control pair identical except for whitespace presentation" do
      compact = PublishMigration.read_fixture(PublishMigration::SCENARIOS.fetch(2))
      pretty = PublishMigration.read_fixture(PublishMigration::SCENARIOS.fetch(3))

      refute_equal compact, pretty
      assert_equal compact.gsub(/\s+/, ""), pretty.gsub(/\s+/, "")
    end

    it "maps the current shortcuts to the HTML4 entry" do
      assert_equal Loofah.method(:document), Loofah.method(:html4_document)
      assert_equal Loofah.method(:fragment), Loofah.method(:html4_fragment)
    end
  end

  context "ordinary formatting and attributes under both entries" do
    PublishMigration::SCENARIOS.each do |scenario|
      PublishMigration::ENTRIES.each do |entry|
        it "#{scenario[:id]} / #{entry}: public cleaning keeps shareable text and legal formatting" do
          skip("Loofah HTML5/gumbo support is unavailable") if entry == :html5 && !Loofah.html5_support?

          result = PublishMigration.replay(scenario, entry)

          assert_equal scenario[:note_inline], result.note_inline_text
          assert_equal scenario[:lede_inline], result.lede_inline_text
          assert_includes result.note_text, PublishMigration::NOTE_MARKER

          # The stock public safelist scrubber preserves the designated ordinary
          # text attribute (Loofah keeps all data-* attributes); the service
          # redaction pass is what removes the internal field.
          assert_equal PublishMigration::INTERNAL_VALUE, result.internal_after_public_strip
          refute result.internal_in_serialized
          assert_empty result.attribute_pairs.select { |(_, name, _)| name == PublishMigration::INTERNAL_ATTRIBUTE }
          refute_includes result.serialized, PublishMigration::INTERNAL_VALUE

          # Shareable, legal formatting and attributes survive the round trip.
          assert_includes result.attribute_pairs, ["a", "href", scenario[:href]]
          assert_includes result.attribute_pairs, ["a", "title", scenario[:link_title]]
          assert_includes result.attribute_pairs, ["p.lede", "class", "lede"]
          assert_includes result.attribute_pairs, ["p.table-note", "class", "table-note"]
          assert_includes result.attribute_pairs, ["table.metrics", "class", "metrics"]
          assert_equal 2, result.attribute_pairs.count { |(_, name, value)| name == "scope" && value == "col" }

          assert_includes result.serialized, "<strong>#{scenario[:note_inline]}</strong>"
          assert_includes result.serialized, scenario[:href]
        end
      end
    end
  end

  context "table-adjacent note attribution" do
    [PublishMigration::SCENARIOS.fetch(0), PublishMigration::SCENARIOS.fetch(1)].each do |scenario|
      it "#{scenario[:id]} / current HTML4: the note stays inside the table content block" do
        result = PublishMigration.replay(scenario, :html4)

        assert_equal scenario[:current_path], result.reread_note_path
        assert_includes result.reread_note_path, "table.metrics"
        assert_equal scenario[:current_path], result.in_memory_note_path
      end

      it "#{scenario[:id]} / candidate HTML5: the note is foster-parented before the table" do
        skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

        result = PublishMigration.replay(scenario, :html5)

        assert_equal scenario[:candidate_path], result.reread_note_path
        refute_includes result.reread_note_path, "table.metrics"
        assert_equal scenario[:candidate_path], result.parsed_note_path
      end

      it "#{scenario[:id]}: the inline emphasis travels with the relocated note block" do
        skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

        current = PublishMigration.replay(scenario, :html4)
        candidate = PublishMigration.replay(scenario, :html5)

        assert_equal scenario[:note_inline], current.note_inline_text
        assert_equal scenario[:note_inline], candidate.note_inline_text
        assert_includes current.reread_note_path, "table.metrics"
        refute_includes candidate.reread_note_path, "table.metrics"
      end
    end
  end

  context "serialize/re-read regression" do
    [PublishMigration::SCENARIOS.fetch(0), PublishMigration::SCENARIOS.fetch(1)].each do |scenario|
      it "#{scenario[:id]}: cross-entry publish re-read exposes the table-context relocation" do
        skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

        current = PublishMigration.replay(scenario, :html4)
        candidate = PublishMigration.replay(scenario, :html5)

        # Same-entry read-back of each pipeline's own published bytes is stable.
        assert_equal scenario[:current_path], current.reread_note_path
        assert_equal scenario[:candidate_path], candidate.reread_note_path

        # The old (HTML4) published bytes, read by the candidate HTML5 reader,
        # move the note out of the table -- the migration risk the regression
        # must catch from the actual serialized artifact.
        assert_equal scenario[:candidate_path], current.cross_reread_note_path

        # The candidate bytes already carry the note as a sibling before the
        # table, so an HTML4 re-read keeps that attribution.
        assert_equal scenario[:candidate_path], candidate.cross_reread_note_path
      end

      it "#{scenario[:id]}: equal serialized attributes can still hide a structural move" do
        skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

        current = PublishMigration.replay(scenario, :html4)
        candidate = PublishMigration.replay(scenario, :html5)

        # The attribute-only observation is identical across entries ...
        assert_equal current.attribute_pairs, candidate.attribute_pairs
        assert(PublishMigration.attribute_only_equivalent?(current, candidate))

        # ... while the semantic structure is not.
        refute_equal current.reread_note_path, candidate.reread_note_path
        refute_equal current.outline, candidate.outline
        refute PublishMigration.structurally_equivalent?(current, candidate)
        assert_equal :rereview_required, PublishMigration.decision(current, candidate)
      end
    end

    it "whitespace-only control keeps attribution through serialize and re-read" do
      [PublishMigration::SCENARIOS.fetch(2), PublishMigration::SCENARIOS.fetch(3)].each do |scenario|
        PublishMigration::ENTRIES.each do |entry|
          result = PublishMigration.replay(scenario, entry)

          assert_equal scenario[:stable_path] || scenario[:current_path], result.reread_note_path
          refute_includes result.reread_note_path, "table.metrics"
          assert_equal scenario[:note_inline], result.note_inline_text
        end
      end

      compact = PublishMigration.replay(PublishMigration::SCENARIOS.fetch(2), :html4)
      pretty = PublishMigration.replay(PublishMigration::SCENARIOS.fetch(3), :html4)
      assert_equal compact.reread_note_path, pretty.reread_note_path
      assert_equal compact.attribute_pairs, pretty.attribute_pairs
      assert_equal compact.outline, pretty.outline
      assert_equal PublishMigration.canonical_text(compact.note_text),
                   PublishMigration.canonical_text(pretty.note_text)
      refute_equal compact.serialized, pretty.serialized
      assert_equal :reuse_old_approval, PublishMigration.decision(compact, pretty)
    end

    it "whitespace control is stable when the snippet is parsed as a full document" do
      skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

      control = PublishMigration::SCENARIOS.fetch(3).merge(kind: :document)
      source = PublishMigration.read_fixture(PublishMigration::SCENARIOS.fetch(3))
      expected = ["html", "body", "div.publication-control", "p.table-note"]

      PublishMigration::ENTRIES.each do |entry|
        result = PublishMigration.replay_source(control, entry, source)
        assert_equal expected, result.reread_note_path
      end
    end
  end

  context "old publish approval reuse" do
    it "classifies every fixture from the final re-read structure" do
      skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

      decisions = PublishMigration::SCENARIOS.to_h do |scenario|
        current = PublishMigration.replay(scenario, :html4)
        candidate = PublishMigration.replay(scenario, :html5)
        [scenario[:id], PublishMigration.decision(current, candidate)]
      end

      assert_equal :rereview_required, decisions["page"]
      assert_equal :rereview_required, decisions["fragment"]
      assert_equal :reuse_old_approval, decisions["control-compact"]
      assert_equal :reuse_old_approval, decisions["control-pretty"]
    end

    it "prints the replay matrix with the approval basis" do
      skip("Loofah HTML5/gumbo support is unavailable") unless Loofah.html5_support?

      report = PublishMigration.report
      puts "\n#{report}"

      assert_includes report, "Loofah HTML5 migration publish regression matrix"
      assert_includes report, "publication_page.html"
      assert_includes report, "publication_fragment.html"
      assert_includes report, "attribution_control_compact.html"
      assert_includes report, "attribution_control_pretty.html"
      assert_includes report, "REUSE-OLD-APPROVAL"
      assert_includes report, "REREVIEW-REQUIRED"
    end
  end
end
