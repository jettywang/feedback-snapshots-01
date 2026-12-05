# frozen_string_literal: true

require "helper"

# Regression for producing two finished customer-service article styles from a
# single parsed manuscript:
#
#   * a text-only view (every structural element is unwrapped, unsafe
#     subtrees are dropped)
#   * a structure-preserving view (the allowed paragraph/inline structure
#     survives, attributes and unsafe nodes are removed like :whitewash)
#
# The historical failure was workflow-level: both products were generated with
# `scrub!` against the same mutable parsed tree. Generating the text view first
# rewrote the shared tree, so the structure view occasionally lost the
# originally allowed paragraph format.
#
# Loofah::ScrubBehavior::Node#scrub is the non-mutating counterpart to
# `scrub!`: it duplicates the receiver and runs the scrubber on the copy, so
# every callback receives nodes that belong to the selected view. The tests
# pin order independence, isolation of edits made to a finished product,
# callback node identity, regeneration after a raising scrubber, and the
# unchanged explicit in-place `scrub!` contract.
module CustomerArticleDualViews
  ARTICLE_HTML = <<~HTML
    <article class="article" id="faq">
      <h1>客服帮助中心</h1>
      <p>您好，<strong>退换货</strong>请在七天内申请。</p>
      <p>运费说明：<em>包邮</em>地区见公告，<a href="https://example.com/help">帮助页</a>。</p>
      <script>track();</script>
      <p style="color:red">最后一段，<strong>谢谢</strong>。</p>
    </article>
  HTML

  TEXT_PRODUCT_EDIT = "文字版校对标记-58486"
  STRUCTURE_PRODUCT_EDIT = "结构版临时补段-58486"
  FAILING_PARAGRAPH_TEXT = "运费说明"

  EXPECTED_TEXT_FRAGMENTS = [
    "客服帮助中心",
    "您好，退换货请在七天内申请。",
    "运费说明：包邮地区见公告，帮助页。",
    "最后一段，谢谢。"
  ].freeze

  def self.normalize_text(string)
    string.to_s.gsub(/\s+/, "")
  end

  def self.parse_manuscript(entry, html = ARTICLE_HTML)
    case entry
    when :html5_fragment then Loofah.html5_fragment(html)
    when :html5_document then Loofah.html5_document(html)
    when :html4_fragment then Loofah.html4_fragment(html)
    else
      raise ArgumentError, "unknown manuscript entry: #{entry.inspect}"
    end
  end

  # Reduces the article to text. Runs bottom-up so nested elements are
  # unwrapped before their parents; records every node it actually changes.
  class TextOnlyScrubber < Loofah::Scrubber
    attr_reader :changes

    def initialize
      super(direction: :bottom_up)
      @changes = []
    end

    def scrub(node)
      return unless node.element?

      if %w[script style].include?(node.name)
        @changes << [:removed, node]
        node.remove
      else
        @changes << [:unwrapped, node]
        node.before(node.children)
        node.remove
      end
    end
  end

  # Keeps the basic approved structure (mirrors Loofah::Scrubbers::Whitewash
  # against the HTML5 safelist) and records every node it changes.
  class BasicStructureScrubber < Loofah::Scrubber
    attr_reader :changes

    def initialize
      super(direction: :top_down)
      @changes = []
    end

    def scrub(node)
      return Loofah::Scrubber::CONTINUE unless node.element?

      if Loofah::HTML5::Scrub.allowed_element?(node.name)
        if node.attributes.any?
          @changes << [:attributes_stripped, node]
          node.attributes.each { |attribute| node.remove_attribute(attribute.first) }
        end
        Loofah::Scrubber::CONTINUE
      else
        @changes << [:removed, node]
        node.remove
        Loofah::Scrubber::STOP
      end
    end
  end

  # Fails once, after optionally stamping an earlier node, to simulate a
  # cleaning dependency (for example an approval list) being unavailable.
  class FlakyCleaningScrubber < Loofah::Scrubber
    attr_reader :visits

    def initialize(trigger_text, mutate_before_failure: false)
      super(direction: :top_down)
      @trigger_text = trigger_text
      @mutate_before_failure = mutate_before_failure
      @failures_remaining = 1
      @visits = []
    end

    def scrub(node)
      return Loofah::Scrubber::CONTINUE unless node.element? && node.name == "p"

      if node.text.include?("退换货") && @mutate_before_failure
        node.set_attribute("data-partial", "yes")
      end

      if node.text.include?(@trigger_text)
        @visits << node
        if @failures_remaining.positive?
          @failures_remaining -= 1
          raise RuntimeError, "cleaning dependency unavailable for #{@trigger_text.inspect}"
        end
      end

      Loofah::Scrubber::CONTINUE
    end
  end

  # Visits every element of the selected view, records the exact callback
  # nodes and stamps them with the view label.
  class ViewIdentityScrubber < Loofah::Scrubber
    attr_reader :recorded

    def initialize(view_label)
      super(direction: :top_down)
      @view_label = view_label
      @recorded = []
    end

    def scrub(node)
      return Loofah::Scrubber::CONTINUE unless node.element?

      @recorded << node
      node.set_attribute("data-view", @view_label)
      Loofah::Scrubber::CONTINUE
    end
  end
end

class ArticleDualViewsTest < Loofah::TestCase
  def assert_complete_text_product(text_view)
    normalized = CustomerArticleDualViews.normalize_text(text_view.text)
    CustomerArticleDualViews::EXPECTED_TEXT_FRAGMENTS.each do |fragment|
      assert_includes normalized, CustomerArticleDualViews.normalize_text(fragment)
    end
    refute_includes normalized, "track();"
  end

  def assert_complete_structure_product(structure_view)
    assert_equal 1, structure_view.css("h1").length
    assert_equal 3, structure_view.css("p").length
    assert_equal 2, structure_view.css("strong").length
    assert_equal 1, structure_view.css("em").length
    assert_equal 1, structure_view.css("a").length
    assert_nil structure_view.at_css("script")

    assert_empty structure_view.at_css("article").attributes
    structure_view.css("p").each { |paragraph| assert_empty paragraph.attributes }
    assert_empty structure_view.at_css("a").attributes

    assert_includes structure_view.text, "退换货"
    assert_includes structure_view.text, "包邮"
    assert_includes structure_view.text, "谢谢"
  end

  context "the non-destructive #scrub entry point" do
    it "returns an independent cleaned copy and leaves the manuscript unchanged" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      original_serialization = manuscript.to_s

      view = manuscript.scrub(:whitewash)

      assert_instance_of Loofah::HTML5::DocumentFragment, view
      refute_same manuscript, view
      assert_equal original_serialization, manuscript.to_s

      assert_equal "article", manuscript.at_css("article")["class"]
      assert manuscript.at_css("script")
      assert_nil view.at_css("script")
      assert_empty view.at_css("article").attributes
    end

    it "works for full documents and for a single node subtree" do
      document = CustomerArticleDualViews.parse_manuscript(:html5_document)
      document_view = document.scrub(:whitewash)

      refute_same document, document_view
      assert document.at_css("script")
      assert_nil document_view.at_css("script")
      assert_equal 3, document_view.css("p").length
      assert_equal "article", document.at_css("article")["class"]

      fragment = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      first_paragraph = fragment.at_css("p")
      renamed = first_paragraph.scrub(
        Loofah::Scrubber.new do |node|
          node.name = "section" if node.element? && node.name == "p"
          Loofah::Scrubber::CONTINUE
        end
      )

      assert_equal "section", renamed.name
      assert_equal "p", fragment.at_css("p").name
      assert_equal "退换货", fragment.at_css("p strong").text
    end
  end

  context "two finished products from one manuscript" do
    it "text-first: the text view is complete and the later structure view keeps every allowed paragraph" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      text_scrubber = CustomerArticleDualViews::TextOnlyScrubber.new
      text_view = manuscript.scrub(text_scrubber)
      text_view.add_child(
        Nokogiri::XML::Text.new(CustomerArticleDualViews::TEXT_PRODUCT_EDIT, text_view.document)
      )

      structure_scrubber = CustomerArticleDualViews::BasicStructureScrubber.new
      structure_view = manuscript.scrub(structure_scrubber)

      assert_complete_text_product(text_view)
      assert_includes(
        CustomerArticleDualViews.normalize_text(text_view.text),
        CustomerArticleDualViews::TEXT_PRODUCT_EDIT
      )
      assert_complete_structure_product(structure_view)

      refute_includes structure_view.to_s, CustomerArticleDualViews::TEXT_PRODUCT_EDIT
      refute_includes manuscript.to_s, CustomerArticleDualViews::TEXT_PRODUCT_EDIT

      assert_equal 3, manuscript.css("p").length
      assert manuscript.at_css("script")
      assert_equal "article", manuscript.at_css("article")["class"]
      assert_equal "color:red", manuscript.at_css("p[style]")["style"]

      text_scrubber.changes.each do |_action, node|
        assert_same text_view.document, node.document
        assert_nil node.parent
      end

      structure_scrubber.changes.each do |_action, node|
        assert_same structure_view.document, node.document
      end
      article_change = structure_scrubber.changes.map(&:last).find { |node| node.name == "article" }
      assert article_change
      assert article_change.equal?(structure_view.at_css("article"))
      assert_empty article_change.attributes
      script_change = structure_scrubber.changes.map(&:last).find { |node| node.name == "script" }
      assert script_change
      assert_nil script_change.parent
      refute script_change.equal?(manuscript.at_css("script"))

      refute_same manuscript.document, text_view.document
      refute_same manuscript.document, structure_view.document
      refute_same text_view.document, structure_view.document
    end

    it "structure-first with an edit to the finished structure product in between stays isolated" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      structure_scrubber = CustomerArticleDualViews::BasicStructureScrubber.new
      structure_view = manuscript.scrub(structure_scrubber)
      assert_complete_structure_product(structure_view)

      structure_view.at_css("h1").add_next_sibling(
        "<p>#{CustomerArticleDualViews::STRUCTURE_PRODUCT_EDIT}</p>"
      )
      assert_equal 4, structure_view.css("p").length
      assert_includes structure_view.to_s, CustomerArticleDualViews::STRUCTURE_PRODUCT_EDIT

      text_view = manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)

      assert_complete_text_product(text_view)
      assert_includes structure_view.text, CustomerArticleDualViews::STRUCTURE_PRODUCT_EDIT
      refute_includes CustomerArticleDualViews.normalize_text(text_view.text),
                      CustomerArticleDualViews::STRUCTURE_PRODUCT_EDIT
      refute_includes manuscript.to_s, CustomerArticleDualViews::STRUCTURE_PRODUCT_EDIT

      assert_equal 3, manuscript.css("p").length
      assert manuscript.at_css("script")
      assert_equal 1, manuscript.css("p[style]").length
    end

    it "produces the same two products in either generation order" do
      text_first_manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      text_first_text = text_first_manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)
      text_first_structure = text_first_manuscript.scrub(
        CustomerArticleDualViews::BasicStructureScrubber.new
      )

      structure_first_manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      structure_first_structure = structure_first_manuscript.scrub(
        CustomerArticleDualViews::BasicStructureScrubber.new
      )
      structure_first_text = structure_first_manuscript.scrub(
        CustomerArticleDualViews::TextOnlyScrubber.new
      )

      assert_equal(
        CustomerArticleDualViews.normalize_text(text_first_text.text),
        CustomerArticleDualViews.normalize_text(structure_first_text.text)
      )
      assert_equal text_first_structure.to_s, structure_first_structure.to_s
      assert_complete_structure_product(text_first_structure)
      assert_complete_structure_product(structure_first_structure)
    end
  end

  context "scrub callbacks receive the selected view's nodes" do
    it "routes recorded callback nodes and mutations to the generated view across entries" do
      entries = Loofah.html5_support? ? %i[html5_fragment html5_document html4_fragment] : %i[html4_fragment]

      entries.each do |entry|
        manuscript = CustomerArticleDualViews.parse_manuscript(entry)
        probe = CustomerArticleDualViews::ViewIdentityScrubber.new("view-#{entry}")
        view = manuscript.scrub(probe)

        refute_empty probe.recorded
        probe.recorded.each do |node|
          assert_same view.document, node.document
          assert_equal "view-#{entry}", node["data-view"]
        end

        stamped_nodes = view.css("[data-view='view-#{entry}']")
        assert_equal probe.recorded.length, stamped_nodes.length
        assert_empty manuscript.css("[data-view]")

        target = probe.recorded.find { |node| node.element? && node.name == "p" && node.text.include?("退换货") }
        assert target
        view_paragraph = view.css("p").find { |paragraph| paragraph.text.include?("退换货") }
        assert target.equal?(view_paragraph)
        refute target.equal?(manuscript.css("p").find { |paragraph| paragraph.text.include?("退换货") })
      end
    end

    it "keeps every node recorded for one product distinct from the shared manuscript tree" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      text_scrubber = CustomerArticleDualViews::TextOnlyScrubber.new
      text_view = manuscript.scrub(text_scrubber)
      structure_scrubber = CustomerArticleDualViews::BasicStructureScrubber.new
      structure_view = manuscript.scrub(structure_scrubber)

      source_elements = manuscript.css("*")
      text_scrubber.changes.map(&:last).each do |node|
        assert_same text_view.document, node.document
        assert source_elements.none? { |source_node| source_node.equal?(node) }
      end
      structure_scrubber.changes.map(&:last).each do |node|
        assert_same structure_view.document, node.document
        assert source_elements.none? { |source_node| source_node.equal?(node) }
      end

      refute_same text_view.document, structure_view.document
    end
  end

  context "a cleaning failure leaves the manuscript reusable" do
    it "discards the partial view, leaves the original intact, and regenerates both products" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      original_serialization = manuscript.to_s

      failing = CustomerArticleDualViews::FlakyCleaningScrubber.new(
        CustomerArticleDualViews::FAILING_PARAGRAPH_TEXT,
        mutate_before_failure: true
      )
      error = assert_raises(RuntimeError) do
        manuscript.scrub(failing)
      end
      assert_match(/cleaning dependency unavailable/, error.message)

      assert_equal original_serialization, manuscript.to_s
      assert_equal 3, manuscript.css("p").length
      assert manuscript.at_css("script")
      assert_nil manuscript.at_css("p[data-partial]")
      assert_equal 1, failing.visits.length

      recovered = manuscript.scrub(failing)
      assert_instance_of Loofah::HTML5::DocumentFragment, recovered
      assert_equal 2, failing.visits.length
      assert recovered.at_css("script")

      text_view = manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)
      structure_view = manuscript.scrub(CustomerArticleDualViews::BasicStructureScrubber.new)
      assert_complete_text_product(text_view)
      assert_complete_structure_product(structure_view)
    end

    it "recovers from a failed alternate cleaning after editing a finished product" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      text_view = manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)
      text_view.add_child(Nokogiri::XML::Text.new("勘误-58486", text_view.document))

      alternate = CustomerArticleDualViews::FlakyCleaningScrubber.new("包邮")
      alternate_error = assert_raises(RuntimeError) do
        manuscript.scrub(alternate)
      end
      assert_match(/cleaning dependency unavailable/, alternate_error.message)

      structure_view = manuscript.scrub(CustomerArticleDualViews::BasicStructureScrubber.new)
      fresh_text_view = manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)

      assert_complete_structure_product(structure_view)
      assert_complete_text_product(fresh_text_view)
      refute_includes CustomerArticleDualViews.normalize_text(fresh_text_view.text), "勘误-58486"
      assert_equal 3, manuscript.css("p").length
    end

    it "keeps the explicit in-place control group mutating the receiver" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      returned = manuscript.scrub!(:whitewash)

      assert_same manuscript, returned
      assert_nil manuscript.at_css("script")
      assert_equal 3, manuscript.css("p").length
      assert_empty manuscript.at_css("article").attributes
    end
  end

  context "ordinary scrubbers keep operating on their own nodes" do
    it "runs built-in scrubbers through the copy view without touching the source" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      stripped = manuscript.scrub(:strip)
      refute_same manuscript, stripped
      assert manuscript.at_css("script")
      assert_nil stripped.at_css("script")
      assert_includes stripped.text, "track();"

      whitened = manuscript.scrub(:whitewash)
      assert_nil whitened.at_css("script")
      assert_empty whitened.at_css("a").attributes
      assert_equal "https://example.com/help", manuscript.at_css("a")["href"]
    end

    it "runs a built-in scrubber directly on a node subtree and returns that node" do
      fragment = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      article = fragment.at_css("article")

      returned = article.scrub!(:whitewash)

      assert_same article, returned
      assert_empty article.attributes
      assert_nil article.at_css("script")
      assert_equal 3, article.css("p").length
      assert_equal "article", fragment.at_css("article").name
    end

    it "keeps block and subclass scrubber traversal contracts unchanged" do
      fragment = CustomerArticleDualViews.parse_manuscript(:html5_fragment)
      visited = []
      block_scrubber = Loofah::Scrubber.new do |node|
        visited << node.name if node.element?
        Loofah::Scrubber::CONTINUE
      end

      fragment.scrub!(block_scrubber)

      assert_includes visited, "article"
      assert_includes visited, "p"
      assert_includes visited, "strong"
      assert_equal fragment, fragment.scrub!(Loofah::Scrubber.new { Loofah::Scrubber::CONTINUE })
    end
  end

  context "the shared-tree contamination symptom stays pinned" do
    it "loses allowed paragraphs when a destructive text scrub runs in place first" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      manuscript.scrub!(CustomerArticleDualViews::TextOnlyScrubber.new)
      assert_equal 0, manuscript.css("p").length

      manuscript.scrub!(:whitewash)
      assert_equal 0, manuscript.css("p").length
    end

    it "avoids the symptom by generating each product on its own view" do
      manuscript = CustomerArticleDualViews.parse_manuscript(:html5_fragment)

      text_view = manuscript.scrub(CustomerArticleDualViews::TextOnlyScrubber.new)
      structure_view = manuscript.scrub(CustomerArticleDualViews::BasicStructureScrubber.new)

      assert_complete_text_product(text_view)
      assert_complete_structure_product(structure_view)
      assert_equal 3, manuscript.css("p").length
      assert manuscript.at_css("script")
    end
  end
end

