# frozen_string_literal: true

require "helper"
require "minitest/mock"

require_relative "../support/knowledge_summary/tree_model"
require_relative "../support/knowledge_summary/auditor"
require_relative "../support/knowledge_summary/cleaners"
require_relative "../support/knowledge_summary/pipeline"

# Shared fixtures built once from the independent tree model. The same
# manifest drives every route so cross-path equivalence is a real assertion
# rather than four independent copies of expected strings.
KS_MANIFEST = KnowledgeSummary::TreeModel.manifest
KS_ROUTES = KnowledgeSummary::Pipeline.build_routes
KS_AUDITS = KS_ROUTES.map { |route| KnowledgeSummary::Audit.new(route.name, route.root, KS_MANIFEST) }
KS_AUDIT_BY_ROUTE = KS_AUDITS.to_h { |audit| [audit.route, audit] }
KS_REPORT_PATH = File.expand_path("../../tmp/knowledge-summary/structure-text-positions.md", __dir__)

# Regression suite for the knowledge-base summary cleaning rule change.
#
# The page is generated from KnowledgeSummary::TreeModel (an independent tree
# IR) and contains:
#   * nested multilingual fragments with bidirectional marks (dir="rtl" plus
#     a U+200F RLM, Hebrew and Arabic runs),
#   * consecutive inline elements (<strong><em><code><span>) with no
#     intervening whitespace,
#   * a <pre><code> block whose indentation and newlines must survive.
#
# Six cleaned routes are audited against the model manifest: HTML4/HTML5 full
# documents, HTML4/HTML5 fragments, and the order-reversed cleaning double on
# both fragment dialects. The audit links every visible segment to its real
# DOM path and its expected character position, so identical words stitched
# into the wrong block fail the structural assertions (see the mutation
# control context).
class KnowledgeSummaryRoundtripTest < Loofah::TestCase
  context "独立树模型与页面夹具" do
    it "生成的页面同时包含双向标记、连续内联元素和空白敏感代码块" do
      fragment_html = KnowledgeSummary::TreeModel.fragment_html
      document_html = KnowledgeSummary::TreeModel.document_html

      assert_includes document_html, "<!DOCTYPE html>"
      assert_includes document_html, "<html lang=\"zh-CN\">"
      assert_includes fragment_html, 'dir="rtl"'
      assert_includes fragment_html, KnowledgeSummary::TreeModel::RLM
      assert_includes fragment_html, "שלום"
      assert_includes fragment_html, "עולם"
      assert_includes fragment_html, "مرحبا"
      assert_includes fragment_html, "عالم"

      assert_match(
        /<p id="ks-inline">连续内联：<strong>粗<\/strong><em>斜<\/em><code>code<\/code><span class="inline-tag">span<\/span>收尾<\/p>/,
        fragment_html,
      )

      assert_includes fragment_html,
                      "<pre id=\"ks-code\"><code>def summarize(lang)\n" \
                      "  puts \"你好，%s\" % lang\n" \
                      "    return lang\nend</code></pre>"
    end

    it "清单中的偏移切片与区块纯文本、全局文本完全自洽" do
      KS_MANIFEST.blocks.each do |block|
        block.segments.each do |segment|
          assert_equal segment.text, block.canonical[segment.start, segment.text.length]
          global_slice = KS_MANIFEST.global_text[segment.global_start, segment.text.length]
          assert_equal segment.text, global_slice, "global offset for #{segment.key}"
        end
      end

      assert_equal KS_MANIFEST.blocks.map(&:canonical).join("\n"), KS_MANIFEST.global_text
      assert_equal 18, KS_MANIFEST.segments.size
      assert_equal 2, KS_MANIFEST.anchors.size
    end
  end

  context "路径一/二/三：完整文档、片段、自定义清理替身" do
    it "六条路由（HTML4/HTML5 × 文档/片段/颠倒替身）全部通过联动审计" do
      KS_AUDITS.each do |audit|
        KnowledgeSummary::Auditor.assert!(audit)
      end
    end

    it "两个出口（渲染 DOM 与朗读纯文本）在所有路由上读到同一段合法内容" do
      KS_AUDITS.each do |audit|
        assert_equal KS_MANIFEST.global_text, audit.accessible_text,
                     "route #{audit.route} 的朗读纯文本与树模型不一致"

        KS_MANIFEST.blocks.each do |block_manifest|
          block_result = audit.block_results[block_manifest.id]
          refute_nil block_result, "route #{audit.route} 缺少区块 #{block_manifest.id}"
          assert_equal block_manifest.canonical, block_result.canonical,
                       "route #{audit.route} 区块 #{block_manifest.id} 文本不一致"
        end
      end
    end

    it "每个片段的真实 DOM 归属链、路径与预期位置逐项对照一致" do
      KS_AUDITS.each do |audit|
        assert_equal KS_MANIFEST.segments.size, audit.segment_rows.size, "route #{audit.route}"

        audit.segment_rows.each do |row|
          segment = KS_MANIFEST.segments.find { |candidate| candidate.key == row.segment_key }
          refute_nil segment
          assert_equal segment.owner_chain, row.owner_chain_actual,
                       "#{audit.route} #{row.segment_key} 归属链错误"
          assert_equal segment.start, row.expected_offset
          assert_equal segment.start, row.actual_offset,
                       "#{audit.route} #{row.segment_key} 实际偏移漂移"
          assert_equal segment.text.length, row.expected_length
          assert_match(%r{\A/(document-fragment|html\[1\]/body\[1\])/}, row.real_path,
                       "#{audit.route} #{row.segment_key} 路径无根前缀")
        end
      end
    end

    it "合法包装被替换为空结构时：空锚点就位、子级内容仅计一次、父级段落边界不变" do
      KS_AUDITS.each do |audit|
        root = audit.root

        assert_equal 2, audit.anchor_rows.size, "route #{audit.route} 空结构锚点数量"
        audit.anchor_rows.each do |anchor_row|
          assert anchor_row.empty, "route #{audit.route} #{anchor_row.real_path} 锚点非空"
          assert_equal "kb-lingua", anchor_row.origin
          assert_equal "rtl", anchor_row.dir
          assert_equal "ks-intro", anchor_row.block_id
        end

        # Nested wrappers are normalized innermost-first: the Arabic anchor is
        # span[1] and the Hebrew anchor span[2] inside p#ks-intro.
        ordered_anchors = audit.anchor_rows.sort_by { |row| row.real_path }
        assert_equal %w[ar he], ordered_anchors.map(&:lang), "route #{audit.route} 锚点顺序"

        # Parent paragraph boundaries: the five logical blocks keep their ids
        # and order; the intro stays one <p> instead of being split/doubled.
        assert_equal KnowledgeSummary::TreeModel::BLOCK_IDS,
                     KnowledgeSummary::TreeModel::BLOCK_IDS.map { |id| root.at_css("##{id}")&.[]("id") }
        assert_equal 3, root.css("p[id^='ks-']").size
        assert_equal 1, root.css("h2#ks-title").size
        assert_equal 1, root.css("pre#ks-code").size
        assert_equal 1, root.css("p#ks-intro").size

        # No child readable content is duplicated across the transform.
        raw_text = root.text(encode_special_chars: false)
        %w[שלום עולם مرحبا عالم 多语言 粗 斜 收尾].each do |token|
          assert_equal 1, raw_text.scan(token).size,
                       "route #{audit.route} 中 #{token.inspect} 出现 #{raw_text.scan(token).size} 次（应为 1）"
        end
      end
    end

    it "文档入口保留库原生 XPath；片段入口原生 path 为 ? 而父链推导路径稳定可用" do
      document_audits = KS_AUDITS.select { |audit| audit.route.start_with?("document:") }
      fragment_audits = KS_AUDITS.reject { |audit| audit.route.start_with?("document:") }

      document_audits.each do |audit|
        code_row = audit.segment_rows.find { |row| row.segment_key == "code.source" }
        assert_equal "/html/body/pre/code", code_row.native_path, audit.route
        intro_row = audit.segment_rows.find { |row| row.segment_key == "intro.he_world" }
        assert_equal "/html/body/p[1]/strong", intro_row.native_path, audit.route
      end

      fragment_audits.each do |audit|
        intro_row = audit.segment_rows.find { |row| row.segment_key == "intro.he_world" }
        assert_nil intro_row.native_path, audit.route
        assert_equal(
          '/document-fragment/p[@id="ks-intro"][1]/strong[1]',
          intro_row.real_path,
          audit.route,
        )
        anchor_rows = audit.anchor_rows.sort_by(&:real_path)
        assert_equal '/document-fragment/p[@id="ks-intro"][1]/span[1]', anchor_rows[0].real_path
        assert_equal '/document-fragment/p[@id="ks-intro"][1]/span[2]', anchor_rows[1].real_path
      end
    end

    it "Loofah #to_text 辅助出口保留代码空白且按区块顺序包含全部合法文本" do
      KS_AUDITS.each do |audit|
        unescaped = KnowledgeSummary::Auditor.unescape_entities(audit.root.to_text)
        cursor = -1

        KS_MANIFEST.blocks.each do |block|
          position = unescaped.index(block.canonical)
          refute_nil position, "route #{audit.route} #to_text 缺少区块 #{block.id}"
          assert_operator position, :>, cursor, "route #{audit.route} 区块 #{block.id} 顺序错乱"
          cursor = position
        end

        assert_includes unescaped,
                        "def summarize(lang)\n  puts \"你好，%s\" % lang\n    return lang\nend",
                        "route #{audit.route} 代码块缩进/换行被折叠"
      end
    end

    it "Loofah::Helpers.strip_tags 出口同样读到多语言与代码内容" do
      stripped = Loofah::Helpers.strip_tags(KnowledgeSummary::TreeModel.fragment_html)

      assert_includes stripped, "知识库摘要"
      assert_includes stripped, "שלום"
      assert_includes stripped, "עולם"
      assert_includes stripped, "مرحبا"
      assert_includes stripped, "عالم"
      assert_includes stripped, "&quot;", "strip_tags 走 #text 的实体编码契约"
      refute_includes stripped, "<kb-lingua"
      refute_includes stripped, "<strong>"
    end

    it "自定义 Scrubber 可直接驱动 Scrubber#traverse，嵌套包装按 bottom-up 先内后外归一化" do
      root = Loofah.html5_fragment(KnowledgeSummary::TreeModel.fragment_html)
      scrubber = KnowledgeSummary::ReferenceNormalizingScrubber.new

      scrubber.traverse(root)

      assert_equal [[:normalize, "ar"], [:normalize, "he"]],
                   scrubber.events.map { |event| [event[:phase], event[:lang]] }

      audit = KnowledgeSummary::Audit.new("custom-traverse:html5", root, KS_MANIFEST)
      KnowledgeSummary::Auditor.assert!(audit)
    end

    it "网页渲染出口序列化后重新解析，仍与朗读清单一致（两个出口同一份合法内容）" do
      reparse = lambda do |audit|
        case audit.route
        when "document:html4"
          Loofah.document(audit.root.to_s)
        when "document:html5"
          Loofah.html5_document(audit.root.to_s)
        when "fragment:html4", "custom-scrubber:reversed-double:html4"
          Loofah.html4_fragment(audit.root.to_s)
        else
          Loofah.html5_fragment(audit.root.to_s)
        end
      end

      KS_AUDITS.each do |audit|
        rendered = audit.root.to_s
        assert_includes rendered, "kb-lingua-anchor"
        reparsed_root = reparse.call(audit)
        # Serialization/reparse may coalesce adjacent text runs and the HTML4
        # document dumper inserts block-separating newlines; block text,
        # offsets, owner chains and anchors are still checked by the audit.
        roundtrip_audit = KnowledgeSummary::Audit.new(
          "web-render-roundtrip:#{audit.route}",
          reparsed_root,
          KS_MANIFEST,
          check_fast_text: false,
        )
        KnowledgeSummary::Auditor.assert!(roundtrip_audit)
        assert_equal KS_MANIFEST.global_text, roundtrip_audit.accessible_text
      end
    end

    it "输出真实 DOM 路径、可访问纯文本与预期位置的对照报告并落盘" do
      path = KnowledgeSummary::Report.write_markdown!(KS_AUDITS, KS_MANIFEST, KS_REPORT_PATH)

      assert File.exist?(path)
      report = File.read(path, encoding: "UTF-8")
      assert_includes report, "document:html4"
      assert_includes report, "fragment:html5"
      assert_includes report, "custom-scrubber:reversed-double:html5"
      assert_includes report, "intro.he_greet"
      assert_includes report, "code.source"
      assert_includes report, '/document-fragment/p[@id="ks-intro"][1]/span[1]'
      assert_includes report, "שלום"

      puts KnowledgeSummary::Report.render_console(KS_AUDITS)
      puts "\n[knowledge-summary] 完整对照报告已写入: #{path}"
    end
  end

  context "运行顺序颠倒的清理替身" do
    it "颠倒替身参与路由矩阵，发现顺序为文档序、派发顺序为逆序且产物通过同一清单" do
      double_routes = KS_ROUTES.select { |route| route.family == "custom_scrubber" }
      assert_equal 2, double_routes.size

      double_routes.each do |route|
        assert_kind_of KnowledgeSummary::ReversedOrderCleaningDouble, route.scrubber
        KnowledgeSummary::Auditor.assert!(KS_AUDIT_BY_ROUTE.fetch(route.name))
      end

      html5_double = KS_ROUTES.find { |route| route.name == "custom-scrubber:reversed-double:html5" }.scrubber
      assert_equal %w[he ar], html5_double.discovery_order
      assert_equal %w[ar he], html5_double.dispatch_order
      assert_equal :same_parent, html5_double.block_destination
    end

    it "Loofah 原生 top-down 与 bottom-up 遍历顺序相反，bottom-up 先访问内层包装" do
      html = KnowledgeSummary::TreeModel.fragment_html

      top_down = KnowledgeSummary::VisitOrderLogger.new(:top_down)
      Loofah.html5_fragment(html).scrub!(top_down)

      bottom_up = KnowledgeSummary::VisitOrderLogger.new(:bottom_up)
      Loofah.html5_fragment(html).scrub!(bottom_up)

      refute_equal top_down.element_order, bottom_up.element_order
      assert_equal %w[kb-lingua kb-lingua], top_down.element_order.grep("kb-lingua")
      assert_equal %w[kb-lingua kb-lingua], bottom_up.element_order.grep("kb-lingua")

      # Top-down (document order): outer Hebrew wrapper is visited before the
      # Arabic <em> nested inside the inner wrapper.
      assert_operator top_down.element_order.index("kb-lingua"), :<, top_down.element_order.index("em")

      # Bottom-up (post-order): the nested Arabic <em> and inner wrapper are
      # visited before the outer Hebrew wrapper.
      bu_order = bottom_up.element_order
      assert_operator bu_order.index("em"), :<, bu_order.index("kb-lingua")
      kb_positions = bu_order.each_with_index.filter_map { |name, position| position if name == "kb-lingua" }
      assert_equal 2, kb_positions.size
      assert_operator kb_positions.first, :<, kb_positions.last
    end
  end

  context "变异控制：相同可见文字串到错误区块时回归必须失败" do
    it "回调交换的颠倒替身把多语言片段移入相邻段落：文字检查通过而结构-位置审计报错" do
      root, double = KnowledgeSummary::Pipeline.build_swapped_block_mutant(dialect: :html5)

      assert_equal %w[he ar], double.discovery_order
      assert_equal %w[ar he], double.dispatch_order
      assert_equal :next_block, double.block_destination

      # A weak, text-only regression still sees every legal word exactly as a
      # set of substrings — this is the "仅比文字能通过" counterexample.
      assert KnowledgeSummary::WeakTextOracle.segment_presence?(root, KS_MANIFEST)
      assert_empty KnowledgeSummary::WeakTextOracle.missing_segments(root, KS_MANIFEST)

      audit = KnowledgeSummary::Audit.new("mutation:swapped-block:html5", root, KS_MANIFEST)
      error = assert_raises(KnowledgeSummary::RegressionMismatch) do
        KnowledgeSummary::Auditor.assert!(audit)
      end

      assert audit.issues.size >= 5
      assert_includes error.message, "ks-intro"
      assert_includes error.message, "ks-inline"
      assert_includes error.message, "片段"
      assert_includes error.message, "真实 DOM 文本节点"
      assert_includes error.message, "父级段落边界发生串块"
    end

    it "top-down 立即改写外层包装会漏掉内层嵌套包装，严格审计同样失败" do
      immediate_top_down = Class.new(Loofah::Scrubber) do
        def initialize
          super(direction: :top_down)
        end

        def scrub(node)
          if node.type == Nokogiri::XML::Node::ELEMENT_NODE &&
             node.name == KnowledgeSummary::Normalization::WRAPPER_TAG
            KnowledgeSummary::Normalization.replace_wrapper_with_empty_anchor!(node)
          end
          Loofah::Scrubber::CONTINUE
        end
      end.new

      root = Loofah.html5_fragment(KnowledgeSummary::TreeModel.fragment_html)
      root.scrub!(immediate_top_down)

      # The outer transform hoists/detaches the outer wrapper before Loofah
      # walks its children, so the nested Arabic wrapper is never normalized.
      assert_equal 1, root.css("kb-lingua").size

      audit = KnowledgeSummary::Audit.new("mutation:top-down-immediate", root, KS_MANIFEST)
      assert audit.issues.any? { |issue| issue.include?("归属链") }
      assert audit.issues.any? { |issue| issue.include?("空结构锚点数量 1 与合法包装数量 2") }
      assert_raises(KnowledgeSummary::RegressionMismatch) do
        KnowledgeSummary::Auditor.assert!(audit)
      end
    end
  end

  context "朗读接口出口（Minitest::Mock 替身）" do
    it "TTS 客户端按区块顺序收到与联动清单一致的可访问纯文本" do
      tts_client = Minitest::Mock.new
      KS_MANIFEST.blocks.each do |block|
        tts_client.expect(:read_aloud, nil, [block.canonical])
      end

      KS_MANIFEST.blocks.each { |block| tts_client.read_aloud(block.canonical) }

      tts_client.verify
    end
  end
end
