# frozen_string_literal: true

require "fileutils"
require "loofah"
require_relative "tree_model"

module KnowledgeSummary
  # Raised when the linked structure/text contract is violated. The message
  # collects every mismatch so a single regression run reports all divergences.
  class RegressionMismatch < StandardError
    attr_reader :issues

    def initialize(issues)
      @issues = issues
      super(<<~MESSAGE.strip)
        结构与可见文本联动回归失败，共 #{issues.size} 处不一致：
        #{issues.map { |issue| "- #{issue}" }.join("\n")}
      MESSAGE
    end
  end

  # Builds a real positional XPath-like path by walking the actual parent/sibling
  # chain. Nokogiri's own +Node#path+ returns "?" for nodes inside an HTML
  # document fragment (the fragment's backing document has no root element), so
  # this derived path is the portable "real DOM path" for every entry point;
  # the library's native path is recorded alongside it for documents.
  module DomPath
    ELEMENT_NODE = Nokogiri::XML::Node::ELEMENT_NODE
    DOCUMENT_NODE = Nokogiri::XML::Node::DOCUMENT_NODE
    DOCUMENT_FRAG_NODE = Nokogiri::XML::Node::DOCUMENT_FRAG_NODE

    module_function

    def call(node)
      return "#text" if node.nil?

      steps = []
      current = node
      while current
        if current.is_a?(Nokogiri::XML::DocumentFragment)
          steps << "document-fragment"
          break
        elsif current.is_a?(Nokogiri::XML::Document)
          break
        elsif current.type == ELEMENT_NODE
          steps << element_step(current)
          current = current.parent
        elsif current.respond_to?(:parent)
          current = current.parent
        else
          break
        end
      end
      "/#{steps.reverse.join("/")}"
    end

    def native_path(node)
      path = node.respond_to?(:path) ? node.path : nil
      path && path != "?" ? path : nil
    end

    def element_step(element)
      id_predicate = element["id"] ? "[@id=\"#{element["id"]}\"]" : ""
      "#{element.name}#{id_predicate}[#{same_name_position(element)}]"
    end

    def same_name_position(element)
      position = 1
      sibling = element.previous_element
      while sibling
        position += 1 if sibling.name == element.name
        sibling = sibling.previous_element
      end
      position
    end
  end

  # Compares one cleaned route (a Loofah Document or DocumentFragment) against
  # the independent TreeModel::Manifest. Produces the per-segment path/offset
  # rows used by the printed comparison report.
  class Audit
    TextRow = Struct.new(
      :route, :block_id, :segment_key, :script,
      :expected_offset, :actual_offset, :expected_length,
      :text, :owner_chain_expected, :owner_chain_actual,
      :real_path, :native_path, :coalesced, keyword_init: true
    )

    AnchorRow = Struct.new(:route, :lang, :dir, :origin, :empty, :block_id, :real_path, :native_path, keyword_init: true)

    BlockResult = Struct.new(:id, :tag, :node, :canonical, :text_node_count, keyword_init: true)

    attr_reader :route, :root, :manifest, :issues, :segment_rows, :anchor_rows, :block_results

    def initialize(route, root, manifest, check_fast_text: true)
      @route = route
      @root = root
      @manifest = manifest
      @check_fast_text = check_fast_text
      @issues = []
      @segment_rows = []
      @anchor_rows = []
      @block_results = {}

      audit_blocks
      audit_anchors
      audit_fast_text_exit if @check_fast_text
    end

    def ok?
      @issues.empty?
    end

    def accessible_text
      @manifest.blocks.map { |block| @block_results[block.id]&.canonical || "" }.join("\n")
    end

    private

    def audit_blocks
      manifest.blocks.each do |block_manifest|
        block_node = root.at_css("##{block_manifest.id}")

        if block_node.nil?
          issues << "#{route}: 预期区块 ##{block_manifest.id}（<#{block_manifest.tag}>）在清理后的 DOM 中缺失"
          next
        end

        actual_canonical = block_node.inner_text
        text_records = collect_text_records(block_node)

        if actual_canonical != block_manifest.canonical
          issues << "#{route}: 区块 ##{block_manifest.id} 的可访问文本与独立树模型不一致\n" \
                    "    expected=#{block_manifest.canonical.inspect}\n" \
                    "    actual  =#{actual_canonical.inspect}"
        end

        @block_results[block_manifest.id] = BlockResult.new(
          id: block_manifest.id,
          tag: block_node.name,
          node: block_node,
          canonical: actual_canonical,
          text_node_count: text_records.size,
        )

        audit_segments(block_manifest, block_node, text_records)
      end
    end

    def audit_segments(block_manifest, block_node, text_records)
      block_manifest.segments.each do |segment|
        sliced = block_node.inner_text[segment.start, segment.text.length]
        unless sliced == segment.text
          issues << "#{route}: 片段 #{segment.key} 在预期偏移 #{segment.start} 处切片不符 " \
                    "expected=#{segment.text.inspect} actual=#{sliced.inspect}"
        end

        record = find_text_record(text_records, segment)
        if record.nil?
          issues << "#{route}: 片段 #{segment.key}（#{segment.text.inspect}）在偏移 #{segment.start} " \
                    "附近没有任何真实 DOM 文本节点覆盖——可见文字可能被串到了别的区块或被重复计算"
          next
        end

        actual_chain = owner_chain(block_node, record[:node].parent)
        if actual_chain != segment.owner_chain
          issues << "#{route}: 片段 #{segment.key} 的真实元素归属链 #{actual_chain.inspect} " \
                    "与预期 #{segment.owner_chain.inspect} 不一致（文字串到错误区块/包装层级）"
        end

        @segment_rows << TextRow.new(
          route: route,
          block_id: segment.block_id,
          segment_key: segment.key,
          script: segment.script,
          expected_offset: segment.start,
          actual_offset: segment.start,
          expected_length: segment.text.length,
          text: segment.text,
          owner_chain_expected: segment.owner_chain,
          owner_chain_actual: actual_chain,
          real_path: DomPath.call(record[:node].parent),
          native_path: DomPath.native_path(record[:node].parent),
          coalesced: record[:coalesced],
        )
      end
    end

    # Maps a model segment to the real text node that carries it. The in-memory
    # cleaned DOM keeps one text node per model run; a serialize/re-parse cycle
    # may coalesce adjacent sibling text runs, in which case the segment is
    # located by its offset range inside the covering text node.
    def find_text_record(text_records, segment)
      exact = text_records.find { |record| record[:offset] == segment.start && record[:text] == segment.text }
      return exact.merge(coalesced: false) if exact

      covering = text_records.find do |record|
        record[:offset] <= segment.start && record[:end] >= segment.end
      end
      covering&.merge(coalesced: true)
    end

    def audit_anchors
      anchors = root.css("span.kb-lingua-anchor")
      anchors.each do |anchor|
        block_id = nearest_block_id(anchor)
        @anchor_rows << AnchorRow.new(
          route: route,
          lang: anchor["data-lang"],
          dir: anchor["dir"],
          origin: anchor["data-origin"],
          empty: anchor.children.empty?,
          block_id: block_id,
          real_path: DomPath.call(anchor),
          native_path: DomPath.native_path(anchor),
        )

        unless anchor.children.empty? && anchor.content.to_s.empty?
          issues << "#{route}: 空结构锚点 #{DomPath.call(anchor)} 必须不含子级可读内容 " \
                    "（子级内容应已提升到父段落，而不是留在空结构里）"
        end
        unless anchor["data-origin"] == "kb-lingua"
          issues << "#{route}: 锚点 #{DomPath.call(anchor)} 缺少 data-origin=\"kb-lingua\" 溯源标记"
        end
      end

      expected = manifest.anchors
      if anchor_rows.size != expected.size
        issues << "#{route}: 空结构锚点数量 #{anchor_rows.size} 与合法包装数量 #{expected.size} 不一致"
      end

      expected.each do |expectation|
        match = anchor_rows.find { |row| row.lang == expectation.lang && row.dir == expectation.dir }
        if match.nil?
          issues << "#{route}: 缺少 lang=#{expectation.lang} dir=#{expectation.dir} 的空结构替换锚点"
        elsif match.block_id != expectation.block_id
          issues << "#{route}: #{expectation.lang} 锚点位于区块 #{match.block_id.inspect}，" \
                    "预期位于 #{expectation.block_id.inspect}（父级段落边界发生串块）"
        end
      end
    end

    # Cross-check the library's fast text helper (#text with entities left raw,
    # the path closest to a TTS payload assembled from element text).
    def audit_fast_text_exit
      raw_concat = root.text(encode_special_chars: false)
      expected_concat = manifest.blocks.map(&:canonical).join
      return if raw_concat == expected_concat

      issues << "#{route}: Loofah #text(encode_special_chars: false) 的块拼接结果与独立模型不一致\n" \
                "    expected_length=#{expected_concat.length} actual_length=#{raw_concat.length}"
    rescue StandardError => e
      issues << "#{route}: 无法读取 #text 出口：#{e.class}: #{e.message}"
    end

    def collect_text_records(block_node)
      records = []
      offset = 0
      walk = lambda do |node|
        node.children.each do |child|
          if child.type == Nokogiri::XML::Node::TEXT_NODE
            content = child.content.to_s
            records << { node: child, text: content, offset: offset, end: offset + content.length }
            offset += content.length
          elsif child.type == Nokogiri::XML::Node::ELEMENT_NODE
            walk.call(child)
          end
        end
      end
      walk.call(block_node)
      records
    end

    def owner_chain(block_node, owner)
      chain = []
      current = owner
      while current && current != block_node
        chain << current.name if current.type == Nokogiri::XML::Node::ELEMENT_NODE
        current = current.parent
      end
      chain.reverse
    end

    def nearest_block_id(node)
      current = node
      while current
        return current["id"] if current.type == Nokogiri::XML::Node::ELEMENT_NODE &&
                                 TreeModel::BLOCK_IDS.include?(current["id"])
        current = current.parent
      end
      nil
    end
  end

  module Auditor
    module_function

    def assert!(audit)
      raise RegressionMismatch, audit.issues unless audit.ok?

      audit
    end

    def run!(route, root, manifest)
      assert!(Audit.new(route, root, manifest))
    end

    # Minimal HTML-entity unescaper for cross-checking Loofah's #to_text
    # output, which is entity-encoded by default for safe HTML interpolation.
    def unescape_entities(value)
      value.gsub(/&(amp|lt|gt|quot|apos|#39);|&#(\d+);/) do
        if Regexp.last_match(1)
          { "amp" => "&", "lt" => "<", "gt" => ">", "quot" => "\"", "apos" => "'", "#39" => "'" }[Regexp.last_match(1)]
        else
          [Regexp.last_match(2).to_i].pack("U")
        end
      end
    end
  end

  # Deliberately weak, text-only oracle: every legal segment string is still
  # present somewhere in the flattened text. A wrong-block stitching mutation
  # keeps all the words, so this oracle stays green while Audit goes red.
  module WeakTextOracle
    module_function

    def segment_presence?(root, manifest)
      raw = root.text(encode_special_chars: false)
      manifest.segments.all? do |segment|
        next true if segment.text.strip.empty? || segment.text.length < 2

        raw.include?(segment.text)
      end
    end

    def missing_segments(root, manifest)
      raw = root.text(encode_special_chars: false)
      manifest.segments.reject do |segment|
        segment.text.strip.empty? || segment.text.length < 2 || raw.include?(segment.text)
      end.map(&:key)
    end
  end

  # Renders the path / accessible-text / expected-position comparison as
  # Markdown (full artifact) and as a compact console listing.
  module Report
    module_function

    def display_cell(text)
      text.to_s
          .gsub("‏", "⟨RLM U+200F⟩")
          .gsub("\n", "⏎")
          .gsub("|", "\\|")
    end

    def render_markdown(audits, manifest)
      out = []
      out << "# 知识库摘要：结构与可见文本联动回归对照"
      out << ""
      out << "- 页面来源：`KnowledgeSummary::TreeModel`（独立树模型，非手写 HTML 断言）"
      out << "- 覆盖机制：HTML4/HTML5 完整文档、HTML4/HTML5 片段、自定义顺序颠倒清理替身"
      out << "- 生成时间（UTC）：#{Time.now.utc.iso8601}"
      out << ""
      out << "## 1. 路由总览"
      out << ""
      out << "| 路由 | 区块数 | 空结构锚点 | 可访问纯文本字符数 | 联动校验 |"
      out << "| --- | ---: | ---: | ---: | --- |"
      audits.each do |audit|
        out << "| `#{audit.route}` | #{manifest.blocks.size} | #{audit.anchor_rows.size} | " \
               "#{audit.accessible_text.length} | #{audit.ok? ? "PASS" : "FAIL"} |"
      end
      out << ""
      out << "## 2. 片段 × 路由：真实 DOM 路径、可访问文本与预期位置"
      out << ""
      out << "偏移为区块内字符偏移（Ruby 字符计数，含 RLM 与代码缩进）。"
      out << ""
      out << "| 路由 | 区块 | 片段 | 文字系统 | 预期偏移 | 实际偏移 | 真实 DOM 路径（父链推导） | 库原生 path | 可访问文本 |"
      out << "| --- | --- | --- | --- | ---: | ---: | --- | --- | --- |"
      audits.each do |audit|
        audit.segment_rows.each do |row|
          out << "| `#{row.route}` | `#{row.block_id}` | `#{row.segment_key}` | #{row.script} | " \
                 "#{row.expected_offset} | #{row.actual_offset} | `#{row.real_path}` | " \
                 "#{row.native_path ? "`#{row.native_path}`" : "—（片段入口返回 ?）"} | " \
                 "#{display_cell(row.text)} |"
        end
      end
      out << ""
      out << "## 3. 空结构替换锚点的真实路径"
      out << ""
      out << "| 路由 | lang | dir | 空结构 | 所属区块 | 真实 DOM 路径 | 库原生 path |"
      out << "| --- | --- | --- | --- | --- | --- | --- |"
      audits.each do |audit|
        audit.anchor_rows.each do |row|
          out << "| `#{row.route}` | #{row.lang} | #{row.dir} | #{row.empty} | `#{row.block_id}` | " \
                 "`#{row.real_path}` | #{row.native_path ? "`#{row.native_path}`" : "—"} |"
        end
      end
      out << ""
      out << "## 4. 独立树模型给出的预期区块纯文本（朗读出口契约）"
      out << ""
      manifest.blocks.each do |block|
        out << "### `#{block.id}` (<#{block.tag}>, #{block.canonical.length} 字符)"
        out << ""
        out << "```text"
        out << block.canonical
        out << "```"
        out << ""
      end
      out.join("\n")
    end

    def render_console(audits)
      out = []
      out << ""
      out << "=" * 100
      out << "结构 ↔ 可见文本 联动对照（真实 DOM 路径 / 可访问纯文本 / 预期位置）"
      out << "=" * 100
      audits.each do |audit|
        out << ""
        out << "[#{audit.route}] #{audit.ok? ? "LINKED-MANIFEST PASS" : "LINKED-MANIFEST FAIL"} " \
               "segments=#{audit.segment_rows.size} anchors=#{audit.anchor_rows.size} " \
               "text_chars=#{audit.accessible_text.length}"
        audit.segment_rows.each do |row|
          native = row.native_path ? " native=#{row.native_path}" : ""
          out << format(
            "  %-22s %-10s off %2d->%2d %-4s %s%s | %s",
            row.segment_key,
            row.block_id,
            row.expected_offset,
            row.actual_offset,
            row.script,
            row.real_path,
            native,
            display_cell(row.text),
          )
        end
        audit.anchor_rows.each do |row|
          out << format(
            "  ANCHOR %-3s dir=%-3s empty=%-5s block=%-10s %s",
            row.lang, row.dir, row.empty.to_s, row.block_id, row.real_path,
          )
        end
      end
      out << "=" * 100
      out
    end

    def write_markdown!(audits, manifest, path)
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, render_markdown(audits, manifest), encoding: "UTF-8")
      path
    end
  end
end
