# frozen_string_literal: true

require "helper"

class UnitTestPreflight < Loofah::TestCase
  # A plain nested fragment used for every ordering so the two arrangements are directly
  # comparable.
  FRAGMENT = %(<div id="wrap"><p id="parent"><b id="child">bold</b></p><span id="leaf">x</span></div>)

  # A logging scrubber that records the same structural descriptor the preflight uses, then
  # optionally mutates the tree or halts. Used to capture the genuine production callback trace.
  class LoggingScrubber < Loofah::Scrubber
    attr_reader :log, :stop_path

    def initialize(log, mode: :continue, direction: :top_down)
      @log = log
      @mode = mode
      @stop_path = nil
      super(direction: direction)
    end

    def scrub(node)
      @log << Loofah::Preflight.describe(node).to_s

      if @mode == :replace && node.element? && node.name == "div" && node["id"] == "wrap"
        replacement = node.document.create_element("section")
        node.children.each { |child| replacement.add_child(child) }
        node.replace(replacement)
        return Loofah::Scrubber::CONTINUE
      end

      if @mode == :stop && node.element? && node["id"] == "parent"
        @stop_path = Loofah::Preflight.describe(node).to_s
        return Loofah::Scrubber::STOP
      end

      Loofah::Scrubber::CONTINUE
    end
  end

  # A scrubber whose behavior depends on the tree it currently sees: it marks each element it
  # actually reaches, exposing what the preceding rule left behind.
  class MarkerScrubber < Loofah::Scrubber
    def scrub(node)
      node["data-seen"] = "yes" if node.element?
      Loofah::Scrubber::CONTINUE
    end
  end

  def fragment(html = FRAGMENT)
    Loofah.fragment(html)
  end

  def element_paths(frag)
    frag.css("*").map { |node| Loofah::Preflight.describe(node).to_s }
  end

  Loofah::TestCase::LOOFAH_HTML_DOCUMENT_FRAGMENT_CLASSES.each do |klass|
    context "on #{klass}" do
      it "leaves the original object untouched" do
        original = klass.parse(FRAGMENT)
        before = original.to_s

        original.preflight_scrub!(LoggingScrubber.new([]), MarkerScrubber.new)

        assert_equal(before, original.to_s)
        assert_nil(original.at_css("[data-seen]"))
      end
    end
  end

  context "single scrubber usage" do
    it "records the same nodes a real top-down scrub! visits" do
      log = []
      production = fragment
      production.scrub!(LoggingScrubber.new(log))

      report = fragment.preflight_scrub!(LoggingScrubber.new([]))

      assert_equal(log, report.run.visit_paths)
      assert_nil(report.run.stop)
    end

    it "accepts a built-in scrubber symbol" do
      report = fragment.preflight_scrub!(:strip)

      assert_equal(1, report.runs.length)
      assert_equal(report.original_html, report.final_html)
    end

    it "reproduces a bottom-up traversal" do
      log = []
      production = fragment
      production.scrub!(LoggingScrubber.new(log, direction: :bottom_up))

      bottom_up = Loofah::Scrubber.new(direction: :bottom_up) { Loofah::Scrubber::CONTINUE }
      report = fragment.preflight_scrub!(bottom_up)

      assert_equal(log.length, report.run.visits.length)
      assert_equal(log, report.run.visit_paths)
    end
  end

  context "two rules, parent-wrapper replacement ordered first" do
    it "matches the production callback trace and records the STOP-less scope" do
      production_log = []
      production = fragment
      production.scrub!(LoggingScrubber.new(production_log, mode: :replace))
      production.scrub!(LoggingScrubber.new(production_log))

      report = fragment.preflight_scrub!(
        LoggingScrubber.new([], mode: :replace),
        LoggingScrubber.new([])
      )

      preflight_paths = report.runs.flat_map(&:visit_paths)
      assert_equal(production_log, preflight_paths)

      # The replacing rule reaches only the wrapper before its subtree is detached and reparented.
      assert_equal(["div@/div[1]"], report.runs.first.visit_paths)

      # The second rule receives the already-replaced tree, not the original div.
      assert_includes(report.runs.last.input_html, "<section>")
      refute_includes(report.runs.last.input_html, "<div")
      assert_includes(report.runs.last.visit_paths, "section@/section[1]")
      assert_includes(report.runs.last.visit_paths, "b@/section[1]/p[1]/b[1]")

      assert_nil(report.runs.first.stop)
      assert_equal(production.to_s, report.final_html)
    end
  end

  context "two rules, child-dependent rule ordered first" do
    it "hands the untouched wrapper to the second rule and matches production" do
      production = fragment
      production.scrub!(MarkerScrubber.new)
      production.scrub!(LoggingScrubber.new([], mode: :replace))

      report = fragment.preflight_scrub!(MarkerScrubber.new, LoggingScrubber.new([], mode: :replace))

      # The first rule walks the complete original tree.
      assert_includes(report.runs.first.visit_paths, "b@/div[1]/p[1]/b[1]")

      # The replacing rule now sees the marked wrapper still named div.
      assert_includes(report.runs.last.input_html, %(<div id="wrap" data-seen="yes">))
      assert_equal(["div@/div[1]"], report.runs.last.visit_paths)
      assert_equal(production.to_s, report.final_html)
    end
  end

  context "a rule that stops a branch" do
    it "records the stop node and the pruned visit scope, scoped to that rule only" do
      production_log = []
      stop_scrubber = LoggingScrubber.new(production_log, mode: :stop)
      production = fragment
      production.scrub!(stop_scrubber)

      report = fragment.preflight_scrub!(
        LoggingScrubber.new([], mode: :stop),
        LoggingScrubber.new([])
      )

      first_run = report.runs.first
      assert_equal(production_log, first_run.visit_paths)
      assert_equal(stop_scrubber.stop_path, first_run.stop.to_s)

      # The stopped subtree (#parent and its #child) is never reached by the stopping rule.
      refute_includes(first_run.visit_paths, "b@/div[1]/p[1]/b[1]")
      assert_includes(first_run.visit_paths, "span@/div[1]/span[1]")

      # STOP does not carry into the next rule, which traverses the still-intact whole tree.
      second_run = report.runs.last
      assert_nil(second_run.stop)
      assert_includes(second_run.visit_paths, "b@/div[1]/p[1]/b[1]")
    end

    it "does not mutate the original even when stopping" do
      original = fragment
      before = original.to_s
      original.preflight_scrub!(LoggingScrubber.new([], mode: :stop))

      assert_equal(before, original.to_s)
    end
  end

  context "re-reading nodes after the run" do
    it "lets descriptors be cross-checked against the resulting element set" do
      report = fragment.preflight_scrub!(
        LoggingScrubber.new([], mode: :replace),
        MarkerScrubber.new
      )

      result = fragment(report.final_html)
      reached = report.runs.last.visits.select { |node| node.type == Nokogiri::XML::Node::ELEMENT_NODE }

      # Every element the second rule reached exists, and was marked, in the final serialized tree.
      reached.each do |node|
        element = result.at_css(node.name)
        refute_nil(element)
        assert_equal("yes", element["data-seen"])
      end
      assert_equal(element_paths(result).sort, reached.map(&:to_s).sort)
    end
  end

  context "compared against a static listing of the initial nodes" do
    it "shows the static list is wrong once a wrapper is replaced" do
      static_fragment = fragment
      before = static_fragment.to_s
      static_paths = element_paths(static_fragment)

      report = static_fragment.preflight_scrub!(LoggingScrubber.new([], mode: :replace))
      actual_paths = report.runs.first.visit_paths

      # The static list assumes the whole original tree is walked.
      assert_includes(static_paths, "b@/div[1]/p[1]/b[1]")

      # The live traversal only reaches the wrapper, so the static prediction does not match.
      refute_equal(static_paths, actual_paths)
      refute_includes(actual_paths, "b@/div[1]/p[1]/b[1]")
      assert_equal(["div@/div[1]"], actual_paths)

      # And the publish-ready object is still pristine.
      assert_equal(before, static_fragment.to_s)
    end
  end

  context "documents" do
    it "runs without mutating the receiver and reports visits" do
      document = Loofah.html5_document(FRAGMENT)
      before = document.to_s

      report = document.preflight_scrub!(MarkerScrubber.new)

      assert_equal(before, document.to_s)
      assert(document.at_css("div")["data-seen"].nil?)
      assert_includes(report.runs.first.visit_paths.join, "div")
    end
  end if Loofah.html5_support?
end
