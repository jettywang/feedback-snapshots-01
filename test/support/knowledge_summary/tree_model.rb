# frozen_string_literal: true

require "loofah"

module KnowledgeSummary
  # Independent tree model for the knowledge-base summary round-trip regression.
  #
  # This model is deliberately built as a small tree IR (nodes with a tag,
  # attributes and ordered children) rather than as hand-written HTML strings.
  # It is the single source of truth for:
  #   * the generated page (full-document and fragment renderings),
  #   * the logical block order and block boundaries,
  #   * the canonical accessible text of every block,
  #   * the expected character offsets of every visible segment.
  #
  # The regression suite compares real Loofah/Nokogiri DOM paths and text nodes
  # against this oracle, so a cleaner that preserves the visible words but
  # stitches them into the wrong block cannot pass a text-only comparison.
  module TreeModel
    RLM = "‏".freeze # RIGHT-TO-LEFT MARK, an explicit bidirectional text mark

    BLOCK_IDS = %w[ks-title ks-intro ks-inline ks-code ks-closing].freeze

    Node = Struct.new(:kind, :name, :attrs, :children, :text, :seg, keyword_init: true) do
      def element?
        kind == :element
      end

      def text?
        kind == :text
      end
    end

    Segment = Struct.new(
      :key, :block_id, :text, :start, :end, :global_start, :global_end,
      :owner_chain, :script, keyword_init: true
    )

    BlockManifest = Struct.new(:id, :tag, :canonical, :global_start, :segments, keyword_init: true)

    AnchorExpectation = Struct.new(:lang, :dir, :block_id, keyword_init: true)

    Manifest = Struct.new(:blocks, :global_text, :segments, :anchors, keyword_init: true)

    module_function

    def element(name, attrs = {}, children = [])
      Node.new(
        kind: :element,
        name: name.to_s,
        attrs: attrs.transform_keys(&:to_s),
        children: Array(children),
        text: nil,
        seg: nil,
      )
    end

    def text(content, segment_key: nil)
      Node.new(
        kind: :text,
        name: "#text",
        attrs: {},
        children: [],
        text: content,
        seg: segment_key,
      )
    end

    # Exact whitespace-sensitive source of the code block (2-space and
    # 4-space indentation plus internal newlines must survive cleaning).
    CODE_SOURCE =
      "def summarize(lang)\n" \
      "  puts \"你好，%s\" % lang\n" \
      "    return lang\n" \
      "end".freeze

    def page
      @page ||= build_page
    end

    def build_page
      title = element("h2", { "id" => "ks-title" }, [
        text("知识库摘要 ", segment_key: "title.zh_lead"),
        element("strong", {}, [text("多语言", segment_key: "title.strong")]),
        text(" 往返", segment_key: "title.zh_tail"),
      ])

      # The legal CMS wrapper + its nested multilingual fragment. The outer
      # wrapper carries the Hebrew run and the inner wrapper the Arabic run;
      # both carry explicit bidirectional markers (dir="rtl" plus an RLM in
      # the Hebrew text). The reference cleaning rule replaces each private
      # wrapper with an empty anchor structure while hoisting its children.
      intro = element("p", { "id" => "ks-intro" }, [
        text("摘要开头 ", segment_key: "intro.prefix"),
        element("kb-lingua", { "data-lang" => "he", "dir" => "rtl" }, [
          text("שלום#{RLM} ", segment_key: "intro.he_greet"),
          element("strong", {}, [text("עולם", segment_key: "intro.he_world")]),
          text(" ", segment_key: "intro.he_gap"),
          element("kb-lingua", { "data-lang" => "ar", "dir" => "rtl" }, [
            text("مرحبا ", segment_key: "intro.ar_greet"),
            element("em", {}, [text("عالم", segment_key: "intro.ar_world")]),
          ]),
        ]),
        text(" 摘要结尾。", segment_key: "intro.suffix"),
      ])

      # Consecutive inline elements with no whitespace text node between the
      # tags: their readable runs must concatenate in document order.
      inline_run = element("p", { "id" => "ks-inline" }, [
        text("连续内联：", segment_key: "inline.lead"),
        element("strong", {}, [text("粗", segment_key: "inline.strong")]),
        element("em", {}, [text("斜", segment_key: "inline.em")]),
        element("code", {}, [text("code", segment_key: "inline.code")]),
        element("span", { "class" => "inline-tag" }, [text("span", segment_key: "inline.span")]),
        text("收尾", segment_key: "inline.tail"),
      ])

      code_block = element("pre", { "id" => "ks-code" }, [
        element("code", {}, [text(CODE_SOURCE, segment_key: "code.source")]),
      ])

      closing = element("p", { "id" => "ks-closing" }, [
        text("朗读出口与渲染出口读到同一段合法内容。", segment_key: "closing.text"),
      ])

      Node.new(
        kind: :page,
        name: "#page",
        attrs: {},
        children: [title, intro, inline_run, code_block, closing],
        text: nil,
        seg: nil,
      )
    end

    def escape_text(value)
      value.gsub("&", "&amp;").gsub("<", "&lt;").gsub(">", "&gt;")
    end

    def escape_attr(value)
      escape_text(value).gsub('"', "&quot;")
    end

    def render(node)
      return escape_text(node.text.to_s) if node.text?

      attributes = node.attrs.map { |key, value| %( #{key}="#{escape_attr(value)}") }.join
      "<#{node.name}#{attributes}>#{render_children(node)}</#{node.name}>"
    end

    def render_children(node)
      node.children.map { |child| render(child) }.join
    end

    # Body-inner HTML consumed by the fragment entry points. Blocks are
    # emitted back-to-back so no pretty-printing whitespace text nodes leak
    # into the expected positions.
    def fragment_html
      render_children(page)
    end

    # Full document consumed by the document entry points.
    def document_html
      "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">" \
        "<title>知识库摘要多语言往返回归页</title></head><body>" \
        "#{fragment_html}</body></html>"
    end

    def script_of(segment_key)
      group = segment_key.split(".").first
      case group
      when "intro"
        lang = segment_key.split(".").last
        if lang.start_with?("he")
          :he
        elsif lang.start_with?("ar")
          :ar
        else
          :zh
        end
      when "code"
        :code
      else
        :zh
      end
    end

    # Expected owner element chain AFTER the reference wrapper rule runs.
    # Private kb-lingua wrappers are removed (their children are hoisted to
    # the parent block); standard inline elements survive. The chain is the
    # ordered element ancestry between the block and the text node's parent.
    def expected_owner_chain(ancestor_chain)
      ancestor_chain.map(&:name).reject { |name| name == "kb-lingua" }
    end

    def manifest
      @manifest ||= build_manifest
    end

    def build_manifest
      blocks = []
      segments = []
      anchors = []
      global_cursor = 0

      page.children.each do |block_node|
        block_id = block_node.attrs.fetch("id")
        block_text = +""
        block_segments = []
        cursor = 0

        collect_text_nodes_with_chain(block_node).each do |text_node, ancestor_chain|
          content = text_node.text.to_s
          start_offset = cursor
          block_text << content
          cursor += content.length

          if text_node.seg
            owner_chain = expected_owner_chain(ancestor_chain)
            segment = Segment.new(
              key: text_node.seg,
              block_id: block_id,
              text: content,
              start: start_offset,
              end: start_offset + content.length,
              global_start: global_cursor + start_offset,
              global_end: global_cursor + start_offset + content.length,
              owner_chain: owner_chain,
              script: script_of(text_node.seg),
            )
            block_segments << segment
            segments << segment
          end
        end

        blocks << BlockManifest.new(
          id: block_id,
          tag: block_node.name,
          canonical: block_text.freeze,
          global_start: global_cursor,
          segments: block_segments,
        )
        global_cursor += block_text.length + 1 # one "\n" block separator
      end

      collect_kb_wrappers(page).each do |wrapper_ref|
        wrapper_node = wrapper_ref.node
        anchors << AnchorExpectation.new(
          lang: wrapper_node.attrs["data-lang"],
          dir: wrapper_node.attrs["dir"],
          block_id: wrapper_ref.parent_chain_block_id,
        )
      end

      global_text = blocks.map(&:canonical).join("\n")
      Manifest.new(blocks: blocks, global_text: global_text, segments: segments, anchors: anchors)
    end

    def collect_text_nodes_with_chain(node, ancestor_chain = [], acc = [])
      node.children.each do |child|
        if child.text?
          acc << [child, ancestor_chain]
        else
          collect_text_nodes_with_chain(child, ancestor_chain + [child], acc)
        end
      end
      acc
    end

    def collect_kb_wrappers(node, acc = [], block_id: nil)
      current_block = node.attrs["id"] if node.element? && BLOCK_IDS.include?(node.attrs["id"])
      block_id ||= current_block
      if node.element? && node.name == "kb-lingua"
        acc << WrapperRef.new(node, block_id)
      end
      node.children.each { |child| collect_kb_wrappers(child, acc, block_id: block_id) }
      acc
    end

    WrapperRef = Struct.new(:node, :parent_chain_block_id)
  end
end
