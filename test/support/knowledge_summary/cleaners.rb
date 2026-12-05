# frozen_string_literal: true

require "loofah"
require_relative "tree_model"
require_relative "auditor"

module KnowledgeSummary
  # Shared implementation of the locked wrapper rule: a legal private
  # +kb-lingua+ wrapper is replaced by an EMPTY anchor structure (the
  # "空结构" replacement) that retains provenance and bidirectional markers,
  # while every child node is hoisted to the wrapper's former position in the
  # parent block. Child readable content and the parent paragraph boundary are
  # therefore preserved exactly once.
  module Normalization
    ANCHOR_CLASS = "kb-lingua-anchor"
    WRAPPER_TAG = "kb-lingua"

    module_function

    def replace_wrapper_with_empty_anchor!(wrapper, block_destination: :same_parent)
      lang = wrapper["data-lang"]
      dir = wrapper["dir"]
      path = DomPath.call(wrapper)
      enclosing_block = nearest_block(wrapper)
      destination_id = enclosing_block&.[]("id")

      anchor = Nokogiri::XML::Element.new("span", wrapper.document)
      anchor["class"] = ANCHOR_CLASS
      anchor["data-origin"] = WRAPPER_TAG
      anchor["data-lang"] = lang
      anchor["dir"] = dir

      case block_destination
      when :same_parent
        # Hoist children in document order immediately before the wrapper,
        # then substitute the empty anchor at the wrapper's position.
        wrapper.children.each { |child| wrapper.add_previous_sibling(child) }
        wrapper.replace(anchor)
      when :next_block
        # Mutation control ("回调交换"): the block-association callback is
        # wired to the NEXT logical block, so the same readable nodes are
        # stitched into the wrong paragraph while no word is lost.
        destination = enclosing_block&.next_element
        destination_id = destination&.[]("id")
        wrapper.children.each { |child| destination.add_child(child) unless destination.nil? }
        wrapper.replace(anchor)
      else
        raise ArgumentError, "unknown block_destination: #{block_destination.inspect}"
      end

      { lang: lang, dir: dir, path: path, destination_id: destination_id }
    end

    def nearest_block(node)
      current = node
      while current
        if current.type == Nokogiri::XML::Node::ELEMENT_NODE &&
           TreeModel::BLOCK_IDS.include?(current["id"])
          return current
        end
        current = current.parent
      end
      nil
    end
  end

  # The candidate/custom cleaning rule under regression. Bottom-up traversal
  # is deliberate: nested legal wrappers must be normalized innermost-first
  # (the same order contract Loofah's built-in :strip and :double_breakpoint
  # scrubbers rely on). Records every normalization event for order assertions.
  class ReferenceNormalizingScrubber < Loofah::Scrubber
    def initialize
      super(direction: :bottom_up)
      @events = []
    end

    attr_reader :events

    def scrub(node)
      if node.type == Nokogiri::XML::Node::ELEMENT_NODE && node.name == Normalization::WRAPPER_TAG
        event = Normalization.replace_wrapper_with_empty_anchor!(node, block_destination: :same_parent)
        @events << { phase: :normalize, lang: event[:lang], path: event[:path], order: @events.size }
      end
      Loofah::Scrubber::CONTINUE
    end
  end

  # The required "运行顺序颠倒的清理替身" (order-reversed cleaning double).
  #
  # It first lets a normal top-down Loofah traversal DISCOVER the legal
  # wrappers in document order (outer Hebrew wrapper before the nested Arabic
  # wrapper), then replays the same normalization callbacks in REVERSE
  # discovery order via #dispatch_reversed!. In :same_parent mode the reversed
  # dispatch is order-safe for nested wrappers and must yield the same linked
  # manifest as the reference scrubber. In :next_block mode it simulates the
  # callback swap that stitches identical visible text into the wrong block;
  # the regression's structure/position audit must reject that output even
  # though a text-only comparison still passes.
  class ReversedOrderCleaningDouble < Loofah::Scrubber
    def initialize(block_destination: :same_parent)
      super(direction: :top_down)
      @block_destination = block_destination
      @targets = []
      @events = []
    end

    attr_reader :events, :targets, :block_destination

    def scrub(node)
      if node.type == Nokogiri::XML::Node::ELEMENT_NODE && node.name == Normalization::WRAPPER_TAG
        @targets << node
        @events << {
          phase: :discover,
          lang: node["data-lang"],
          path: DomPath.call(node),
        }
      end
      Loofah::Scrubber::CONTINUE
    end

    def dispatch_reversed!
      @targets.reverse_each do |wrapper|
        event = Normalization.replace_wrapper_with_empty_anchor!(
          wrapper,
          block_destination: @block_destination,
        )
        @events << {
          phase: :dispatch,
          lang: event[:lang],
          path: event[:path],
          destination_id: event[:destination_id],
        }
      end
      self
    end

    def dispatch_order
      @events.select { |event| event[:phase] == :dispatch }.map { |event| event[:lang] }
    end

    def discovery_order
      @events.select { |event| event[:phase] == :discover }.map { |event| event[:lang] }
    end
  end

  # Records the raw Loofah traversal visit order so the suite can pin the
  # top-down vs bottom-up order contract from lib/loofah/scrubber.rb.
  class VisitOrderLogger < Loofah::Scrubber
    def initialize(direction)
      super(direction: direction)
      @visits = []
    end

    attr_reader :visits

    def scrub(node)
      @visits << if node.type == Nokogiri::XML::Node::ELEMENT_NODE
                   node.name
                 else
                   "#text:#{node.type}"
                 end
      Loofah::Scrubber::CONTINUE
    end

    def element_order
      @visits.reject { |visit| visit.start_with?("#text:") }
    end
  end
end
