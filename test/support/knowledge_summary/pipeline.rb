# frozen_string_literal: true

require "loofah"
require_relative "tree_model"
require_relative "auditor"
require_relative "cleaners"

module KnowledgeSummary
  Route = Struct.new(:name, :family, :dialect, :root, :scrubber, keyword_init: true)

  # Builds the three requested processing paths over the same independent tree
  # model page:
  #   1. full document entry (HTML4/libxml2 and HTML5/Gumbo),
  #   2. fragment entry (Loofah.fragment defaults to HTML4; html5_fragment),
  #   3. the custom scrubber path, represented by the order-reversed
  #      cleaning double (same-parent, order-safe dispatch).
  # Every route is cleaned by the locked wrapper rule before auditing.
  module Pipeline
    module_function

    def build_routes
      [
        document_route(:html4, ->(html) { Loofah.document(html) }),
        document_route(:html5, ->(html) { Loofah.html5_document(html) }),
        fragment_route(:html4, ->(html) { Loofah.fragment(html) }),
        fragment_route(:html5, ->(html) { Loofah.html5_fragment(html) }),
        reversed_double_route(:html4, ->(html) { Loofah.html4_fragment(html) }),
        reversed_double_route(:html5, ->(html) { Loofah.html5_fragment(html) }),
      ]
    end

    def document_route(dialect, parser)
      root = parser.call(TreeModel.document_html)
      scrubber = ReferenceNormalizingScrubber.new
      root.scrub!(scrubber)
      Route.new(name: "document:#{dialect}", family: "full_document", dialect: dialect, root: root, scrubber: scrubber)
    end

    def fragment_route(dialect, parser)
      root = parser.call(TreeModel.fragment_html)
      scrubber = ReferenceNormalizingScrubber.new
      root.scrub!(scrubber)
      Route.new(name: "fragment:#{dialect}", family: "fragment", dialect: dialect, root: root, scrubber: scrubber)
    end

    def reversed_double_route(dialect, parser)
      root = parser.call(TreeModel.fragment_html)
      double = ReversedOrderCleaningDouble.new(block_destination: :same_parent)
      root.scrub!(double)
      double.dispatch_reversed!
      Route.new(
        name: "custom-scrubber:reversed-double:#{dialect}",
        family: "custom_scrubber",
        dialect: dialect,
        root: root,
        scrubber: double,
      )
    end

    # The callback-swapped mutant: identical words, wrong block association.
    def build_swapped_block_mutant(dialect: :html5)
      parser = dialect == :html4 ? ->(html) { Loofah.html4_fragment(html) } : ->(html) { Loofah.html5_fragment(html) }
      root = parser.call(TreeModel.fragment_html)
      double = ReversedOrderCleaningDouble.new(block_destination: :next_block)
      root.scrub!(double)
      double.dispatch_reversed!
      [root, double]
    end
  end
end
