# frozen_string_literal: true

module Loofah
  #
  # A non-mutating "dry run" for one or more scrubbers.
  #
  # Release pipelines sometimes register several custom scrubbers whose order matters: a top-down
  # scrubber may replace a parent wrapper while keeping its children, or may return
  # Loofah::Scrubber::STOP to prune a subtree. Either action changes the tree that the *next*
  # scrubber actually receives. A static list of the original nodes cannot capture this, because the
  # set of visited nodes is decided while the tree is being walked.
  #
  # Preflight drives the real Loofah traversal (Loofah::Scrubber#traverse) against an independent
  # +dup+ of the document or fragment, so it reports exactly which nodes the production scrub would
  # visit and where each scrubber stops, while leaving the object waiting to be published untouched.
  #
  # The entry points mirror the regular scrubbing API:
  #
  #   report = Loofah.html5_fragment(html).preflight_scrub!(rule_one, rule_two)
  #   report.original_html     # the input, unchanged
  #   report.runs              # one Loofah::Preflight::Run per scrubber, in order
  #   report.final_html        # the markup the production scrub would produce
  #
  #   report.runs.each do |run|
  #     run.scrubber           # the scrubber that was run
  #     run.input_html         # the tree handed to this scrubber
  #     run.visits             # ordered descriptors of every node reached
  #     run.stop               # descriptor of the STOP node, or nil
  #   end
  #
  module Preflight
    #
    # An immutable description of a single node captured during a traversal. The descriptor is a
    # snapshot (the underlying node may be replaced or unlinked later), so it is safe to read after
    # the run even though the original node object is no longer reachable.
    #
    Node = Struct.new(:name, :type, :path, keyword_init: true) do
      def to_s
        "#{name}@#{path}"
      end
    end

    #
    # The recorded behavior of one scrubber within a Preflight.
    #
    class Run
      # The Loofah::Scrubber that was traversed.
      attr_reader :scrubber

      # Serialized markup of the tree immediately before this scrubber ran. This is the tree the
      # scrubber truly received, including every change made by earlier scrubbers.
      attr_reader :input_html

      # Ordered Array of Loofah::Preflight::Node descriptors, one per node reached.
      attr_reader :visits

      # The Loofah::Preflight::Node where this top-down scrubber returned Loofah::Scrubber::STOP,
      # or nil when traversal was not halted.
      attr_reader :stop

      def initialize(scrubber, input_html)
        @scrubber = scrubber
        @input_html = input_html
        @visits = []
        @stop = nil
      end

      # The node descriptors in visit order, rendered as strings (e.g. <tt>"div@/div[1]"</tt>).
      def visit_paths
        visits.map(&:to_s)
      end

      def record_visit(node)
        @visits << Preflight.describe(node)
      end

      def record_stop(node)
        @stop = Preflight.describe(node)
      end
    end

    #
    # The result of a preflight. Holds the per-scrubber runs and the markup that the equivalent
    # production scrub would produce.
    #
    class Report
      # Serialized markup of the original, untouched object.
      attr_reader :original_html

      # Array of Loofah::Preflight::Run, in the order the scrubbers were given.
      attr_reader :runs

      # Serialized markup after every scrubber has run on the working copy.
      attr_reader :final_html

      def initialize(original_html, runs, final_html)
        @original_html = original_html
        @runs = runs
        @final_html = final_html
      end

      # The first (and usually only relevant) run, mirroring single-scrubber usage.
      def run
        runs.first
      end
    end

    class << self
      #
      # Build a stable descriptor for +node+ without retaining a reference to it.
      #
      def describe(node)
        Node.new(
          name: node.name,
          type: node.type,
          path: structural_path(node)
        )
      end

      #
      # A Nokogiri +path+ is "?" for nodes inside a document fragment, so build a structural path
      # from ancestor and sibling positions instead. Element steps are 1-indexed among same-named
      # siblings; non-element nodes (text, cdata, comments) use their node type. The same traversal
      # yields the same path, which makes a descriptor re-addressable after the run.
      #
      def structural_path(node)
        steps = []
        current = node
        while current && current.respond_to?(:parent) && current.parent
          steps << step_for(current)
          current = current.parent
        end
        "/#{steps.reverse.join("/")}"
      end

      def step_for(node)
        position = 1
        node.parent.children.each do |sibling|
          break if sibling == node

          position += 1 if sibling.type == node.type && (node.element? ? sibling.name == node.name : true)
        end
        if node.element?
          "#{node.name}[#{position}]"
        else
          "#{node.name.delete_prefix("#")}[#{position}]"
        end
      end

      #
      # Run +scrubbers+ against an independent copy of +scrubbable+, returning a
      # Loofah::Preflight::Report. The receiver is never modified.
      #
      # Each entry in +scrubbers+ may be a Loofah::Scrubber or a symbol naming a built-in scrubber
      # (see Loofah::Scrubbers::MAP), exactly like Loofah::ScrubBehavior#scrub!.
      #
      def run(scrubbable, scrubbers)
        original_html = scrubbable.to_s
        working = scrubbable.dup
        runs = Array(scrubbers).flatten.map do |scrubber|
          execute(working, ScrubBehavior.resolve_scrubber(scrubber))
        end
        Report.new(original_html, runs, working.to_s)
      end

      private

      def execute(scrubbable, scrubber)
        run = Run.new(scrubber, scrubbable.to_s)
        recording = RecordingScrubber.new(scrubber, run)
        scrubbable.scrub!(recording)
        run
      end
    end

    #
    # A Scrubber that delegates to another scrubber while recording each node reached and the node
    # at which traversal is stopped. It keeps the wrapped direction so the production traversal
    # order is reproduced exactly.
    #
    class RecordingScrubber < Scrubber
      def initialize(target, run)
        super(direction: target.direction)
        @target = target
        @run = run
      end

      def scrub(node)
        @run.record_visit(node)
        result = @target.block ? @target.block.call(node) : @target.scrub(node)
        @run.record_stop(node) if result == Scrubber::STOP
        result
      end
    end
  end
end
