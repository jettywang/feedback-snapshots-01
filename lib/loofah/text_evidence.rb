# frozen_string_literal: true

module Loofah
  #
  #  Reports where each character of +to_text+ output came from.
  #
  #  +to_text+ does not expose provenance: a newline in the returned string may be literal text
  #  from the source document, or it may have been inserted while unwrapping a block element or
  #  a +br+. A reviewer who only receives the plain text cannot tell the two apart from the
  #  string alone.
  #
  #  This module replays the same reading and output chain as +to_text+ without mutating the
  #  document, and reports every span of the result with:
  #
  #  * the source node and its path in the live tree,
  #  * the kind of the characters (literal text, literal newline, generated block or +br+
  #    newline, or a newline produced by whitespace collapsing), and
  #  * the character offsets in the final text.
  #
  #  It also reports the structure produced by the newline-block-elements transform, so it is
  #  visible which blocks were replaced by synthetic text nodes. Everything is read from the
  #  live tree, so the report stays accurate after a scrubber has removed a wrapper and left
  #  the text nodes behind (for example, +scrub!(:strip)+).
  #
  #    report = Loofah.html5_fragment("<p>alpha</p><p>beta</p>").to_text_evidence
  #    report.text                     # => "\nalpha\n\nbeta\n"
  #    report.spans.first.kind         # => :block_start_newline
  #
  module TextEvidence
    #
    #  A contiguous range of the final text sharing one origin.
    #
    #  +kind+ is one of:
    #
    #  * +:text+ - literal characters from a text or CDATA node
    #  * +:literal_newline+ - a newline character written in the source text
    #  * +:block_start_newline+ / +:block_end_newline+ - a newline generated while unwrapping a
    #    block element
    #  * +:line_break_newline+ - a newline generated while unwrapping a +br+
    #  * +:processing_instruction+ - text a top-level processing instruction contributes
    #  * +:collapsed_newline+ - the two newlines left when extraneous whitespace was collapsed
    #
    Span = Struct.new(
      :text,
      :start,
      :finish,
      :kind,
      :source,
      :source_path,
      :locator,
      :char_offset,
      :char_length,
      :source_range,
      keyword_init: true,
    ) do
      def range
        start...finish
      end

      def generated?
        [:block_start_newline, :block_end_newline, :line_break_newline].include?(kind)
      end

      def collapsed?
        kind == :collapsed_newline
      end

      def literal?
        [:text, :literal_newline, :processing_instruction].include?(kind)
      end

      def to_h
        {
          "text" => text,
          "range" => [start, finish],
          "kind" => kind.to_s,
          "generated" => generated?,
          "source" => source && {
            "path" => source_path,
            "name" => source.name,
            "type" => source.type,
          },
          "locator" => stringify(locator),
        }
      end

      private

      def stringify(value)
        case value
        when Hash
          value.each_with_object({}) do |(key, entry), result|
            result[key.to_s] = stringify(entry)
          end
        when Array
          value.map { |entry| stringify(entry) }
        when Symbol
          value.to_s
        else
          value
        end
      end
    end

    #
    #  The result of analyzing one document or fragment.
    #
    class Report
      attr_reader :document, :options, :text, :spans, :intermediate, :scope, :scope_path
      attr_reader :text_before_collapse

      def initialize(document, options = {})
        @document = document
        @options = options
        @scope = document.respond_to?(:serialize_root) ? document.serialize_root : nil
        @scope_path = scope_path_for(@scope)
        @spans = []
        @intermediate = []
        @collapsed_contributors = {}
        @path_index = nil
        @text = ""
        @text_before_collapse = ""
        @transformed_tree = nil
        build if @scope
      end

      def to_h
        {
          "text" => @text,
          "text_before_collapse" => @text_before_collapse,
          "options" => @options,
          "scope" => @scope && {
            "path" => @scope_path,
            "name" => @scope.name,
            "type" => @scope.type,
          },
          "spans" => @spans.map(&:to_h),
          "intermediate" => @intermediate,
          "transformed_tree" => transformed_tree,
          "summary" => summary,
        }
      end

      # A serialization of the tree after the newline-block-elements transform: the
      # intermediate structure +to_text+ reads, with the synthetic text nodes visible.
      # Computed on demand because it duplicates and rescans the tree.
      def transformed_tree
        return @transformed_tree if defined?(@transformed_tree_computed) && @transformed_tree_computed

        @transformed_tree_computed = true
        @transformed_tree = compute_transformed_tree
      end

      def summary
        generated = @spans.select(&:generated?)
        {
          "generated_spans" => generated.length,
          "literal_spans" => @spans.count(&:literal?),
          "collapsed_spans" => @spans.count(&:collapsed?),
          "generated_newlines" => generated.sum { |span| span.text.count("\n") },
          "literal_newlines" => @spans.count { |span| span.kind == :literal_newline },
        }
      end

      def spans_for(kind)
        @spans.select { |span| span.kind == kind }
      end

      def generated_spans
        @spans.select(&:generated?)
      end

      def literal_spans
        @spans.select(&:literal?)
      end

      private

      # One leaf of the flattened reading. For a text node +text+ is the encoded content and
      # +start+ is its offset in the flattened text; +source_offsets+ maps each encoded character
      # back to an offset in the node's original content and is only needed when encoding changed
      # the character count. +generated_edge+ is set for a synthetic newline produced by a block
      # or line break.
      Item = Struct.new(
        :text, :kind, :source, :generated_edge, :start, :source_offsets,
        keyword_init: true,
      ) do
        def finish
          start + text.length
        end

        def generated?
          !generated_edge.nil?
        end

        # Offset in the source node's content for character +index+ of the encoded text.
        def source_offset(index)
          source_offsets ? source_offsets[index] : index
        end
      end

      def build
        @items = []
        @scope.children.each do |child|
          next if child.comment?

          item_start = @items.length
          emit(child, true)
          @intermediate << intermediate_entry(child, @items[item_start..])
        end

        @text_before_collapse = lay_out_items
        @text = collapse_whitespace
        @transformed_tree = nil
        @transformed_tree_computed = false
        finalize_positions
      end

      def emit(node, top_level)
        if node.text? || node.cdata?
          emit_text_node(node)
        elsif node.processing_instruction?
          emit_text_node(node) if top_level
        elsif node.element?
          if Loofah::Elements::LINEBREAKERS.include?(node.name)
            emit_element(node)
          else
            node.children.each { |child| emit(child, false) }
          end
        end
      end

      def emit_element(element)
        if Loofah::Elements::INLINE_LINE_BREAK.include?(element.name)
          add_item("\n", :line_break_newline, element, :line_break)
        else
          add_item("\n", :block_start_newline, element, :start)
          element.children.each { |child| emit(child, false) }
          add_item("\n", :block_end_newline, element, :end)
        end
      end

      def add_item(text, kind, source, edge)
        @items << Item.new(text: text, kind: kind, source: source, generated_edge: edge, start: nil)
      end

      def emit_text_node(node)
        content = node.content
        return if content.empty?

        encoded, offsets = encode(content)
        @items << Item.new(text: encoded, kind: :text, source: node, source_offsets: offsets, start: nil)
      end

      # Returns the encoded text and, when encoding changes the character count, a map from each
      # encoded character to an offset in the original content.
      def encode(text)
        return [text, nil] if @options[:encode_special_chars] == false

        encoded = @document.encode_special_chars(text)
        return [encoded, nil] if encoded.length == text.length

        offsets = []
        text.each_char.with_index do |char, index|
          encoded_char = @document.encode_special_chars(char)
          encoded_char.length.times { offsets << index }
        end
        [encoded, offsets]
      end

      def lay_out_items
        offset = 0
        @items.each do |item|
          item.start = offset
          offset += item.text.length
        end
        @items.map(&:text).join
      end

      # Collapse runs of three or more newlines separated only by ASCII whitespace to two
      # newlines, mirroring +Loofah.remove_extraneous_whitespace+. Spans are built here so each
      # output character keeps a source.
      def collapse_whitespace
        flat = @text_before_collapse
        return "" if flat.empty?

        @spans = []
        @plain_cursor = 0
        cursor = 0
        flat.to_enum(:scan, /\n\s*\n\s*\n/).each do
          match = Regexp.last_match
          first = match.begin(0)
          stop = match.end(0)
          add_plain_spans(cursor, first)
          add_collapse_span(first, stop)
          cursor = stop
        end
        add_plain_spans(cursor, flat.length)
        @spans.map(&:text).join
      end

      # Emit spans for the stretch of flattened text in +from...to+, which never intersects a
      # collapse run. Items are visited in order and each stretch starts where the previous one
      # stopped, so this stays linear in the number of items.
      def add_plain_spans(from, to)
        return if to <= from

        index = @plain_cursor || 0
        while index < @items.length && @items[index].finish <= from
          index += 1
        end
        @plain_cursor = index

        while index < @items.length
          item = @items[index]
          break if item.start >= to

          lo = [from, item.start].max
          hi = [to, item.finish].min
          add_item_spans(item, lo - item.start, hi - lo) if hi > lo
          break if item.finish >= to

          index += 1
          @plain_cursor = index
        end
      end

      def add_item_spans(item, offset, length)
        if item.kind == :text
          add_text_spans(item, offset, length)
        else
          @spans << Span.new(
            text: item.text[offset, length],
            start: nil,
            finish: nil,
            kind: item.kind,
            source: item.source,
            source_path: path_of(item.source),
            locator: { edge: item.generated_edge },
          )
        end
      end

      # Split a text stretch at literal newlines so a newline and the text around it are
      # separate spans.
      def add_text_spans(item, offset, length)
        stop = offset + length
        cursor = offset
        while cursor < stop
          newline = item.text.index("\n", cursor)
          newline = stop if newline.nil? || newline >= stop
          if cursor < newline
            @spans << text_span(item, cursor, newline - cursor, :text)
          end
          if newline < stop
            @spans << text_span(item, newline, 1, :literal_newline)
          end
          cursor = newline + 1
        end
      end

      def text_span(item, offset, length, kind)
        source_start = item.source_offset(offset)
        source_stop = item.source_offset(offset + length - 1) + 1
        Span.new(
          text: item.text[offset, length],
          start: nil,
          finish: nil,
          kind: kind,
          source: item.source,
          source_path: path_of(item.source),
          locator: {},
          char_offset: source_start,
          char_length: source_stop - source_start,
          source_range: [source_start, source_stop],
        )
      end

      def add_collapse_span(first, stop)
        @spans << Span.new(
          text: "\n\n",
          start: nil,
          finish: nil,
          kind: :collapsed_newline,
          locator: { collapsed_range: [first, stop] },
        )
        @collapsed_contributors[[first, stop]] = @items.select do |item|
          item.start < stop && item.finish > first
        end
      end

      def finalize_positions
        offset = 0
        @spans.each do |span|
          span.start = offset
          offset += span.text.length
          span.finish = offset
        end
        @spans.each { |span| finalize_locator(span) }
      end

      def finalize_locator(span)
        if span.kind == :collapsed_newline
          contributors = @collapsed_contributors[span.locator[:collapsed_range]] || []
          span.locator[:contributors] = contributors.map do |item|
            {
              "kind" => item.kind.to_s,
              "path" => path_of(item.source),
              "edge" => item.generated_edge&.to_s,
            }
          end.uniq
          return
        end

        return if span.char_offset.nil?

        span.locator[:char_offset] = span.char_offset
        span.locator[:char_length] = span.char_length
        span.locator[:source_range] = span.source_range
      end

      def intermediate_entry(child, items)
        {
          "kind" => intermediate_kind(child),
          "name" => child.name,
          "source_path" => path_of(child),
          "text" => items.map(&:text).join,
          "generated_newlines" => items.count(&:generated?),
        }
      end

      def intermediate_kind(node)
        if node.text? || node.cdata?
          "text"
        elsif node.processing_instruction?
          "processing_instruction"
        elsif node.element?
          if Loofah::Elements::INLINE_LINE_BREAK.include?(node.name)
            "synthetic_text_from_line_break"
          elsif Loofah::Elements::LINEBREAKERS.include?(node.name)
            "synthetic_text_from_block"
          else
            "element"
          end
        else
          "other"
        end
      end

      def compute_transformed_tree
        work = @document.dup
        work.scrub!(:newline_block_elements)
        work.to_s
      rescue StandardError
        nil
      end

      def path_of(node)
        return nil if node.nil?

        @path_index ||= build_path_index
        relative = @path_index[node.pointer_id]
        return @scope_path if relative.nil? || relative.empty?

        @scope_path == "/" ? "/#{relative}" : "#{@scope_path}/#{relative}"
      end

      def build_path_index
        index = { @scope.pointer_id => "" }

        walk = lambda do |node, relative|
          counts = Hash.new(0)
          node.children.each do |child|
            key = test_key(child)
            counts[key] += 1
            segment = "#{test_name(child)}[#{counts[key]}]"
            child_relative = relative.empty? ? segment : "#{relative}/#{segment}"
            index[child.pointer_id] = child_relative
            walk.call(child, child_relative)
          end
        end

        walk.call(@scope, "")
        index
      end

      def test_key(node)
        if node.element?
          [:element, node.name]
        elsif node.text?
          [:text]
        elsif node.cdata?
          [:cdata]
        elsif node.comment?
          [:comment]
        elsif node.processing_instruction?
          [:processing_instruction]
        else
          [:type, node.type]
        end
      end

      def test_name(node)
        case test_key(node)
        when [:text]
          "text()"
        when [:cdata]
          "cdata()"
        when [:comment]
          "comment()"
        when [:processing_instruction]
          "processing-instruction()"
        else
          node.name
        end
      end

      def scope_path_for(scope)
        return "/" if scope.nil?

        path = scope.path
        path == "?" ? "/" : path
      end
    end

    class << self
      #
      #  Analyze +document_or_fragment+ and return a Report whose +text+ equals
      #  +document_or_fragment.to_text(options)+.
      #
      def analyze(document_or_fragment, options = {})
        Report.new(document_or_fragment, options)
      end
    end
  end
end
