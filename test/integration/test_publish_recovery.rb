# frozen_string_literal: true

require "helper"

require "digest"
require "fileutils"
require "json"
require "securerandom"
require "tmpdir"

# Local regression for the knowledge-base pre-publish sequence:
#
#   local draft document
#     -> ordered Loofah paragraph rules with a durable completion ledger
#     -> controllable approval checklist double
#     -> versioned product file
#     -> full re-read / completeness verification
#     -> atomic publish pointer switch
#
# The incident exercised here is the recovery case where a Loofah rule has
# already replaced one ordinary paragraph inside the candidate and then
# fails, followed by a checklist read failure. The regression pins the
# recovery contract:
#
#   * public reads keep returning the previous complete product, through a
#     second, independently re-parsing read entry, at every checkpoint;
#   * a cleaning stage is recorded in the saved ledger only after it has
#     actually completed, and the failed candidate state is persisted;
#   * a failed candidate never shares mutable nodes with the last product;
#   * the recovery rerun executes every rule, including the unfinished one;
#   * the publish pointer changes only after the new product is fully re-read.
#
# All fixtures are ordinary local HTML documents and the checklist is a
# scripted double; no external publishing service is contacted.

module PublicationRecoveryRegression
  ARTICLE_ID = "kb-article-280"
  DRAFT_ID = ARTICLE_ID

  OLD_PARAGRAPH_MARKER = "V1_SHARED_PARAGRAPH_280"
  NEW_PARAGRAPH_MARKER = "V2_TRIMMED_PARAGRAPH_280"
  MUTATION_PREFIX = "CANDIDATE_MUTATION_280_"

  V1_PRODUCT_HTML = <<~HTML.freeze
    <!DOCTYPE html>
    <html lang="zh-CN">
      <head>
        <meta charset="utf-8">
        <title>知识库文章 · 上一份完整成品</title>
      </head>
      <body>
        <article data-doc="#{ARTICLE_ID}">
          <h1>知识库发布回归文章</h1>
          <p>上一份完整成品的普通段落，同源标记 #{OLD_PARAGRAPH_MARKER} 必须始终可读。</p>
          <p>第二段：公开读取必须继续从上一份完整成品取得内容。</p>
          <p>第三段：旧成品的末尾段落完整无缺。</p>
        </article>
      </body>
    </html>
  HTML

  DRAFT_V2_HTML = <<~HTML.freeze
    <!DOCTYPE html>
    <html lang="zh-CN">
      <head>
        <meta charset="utf-8">
        <title>知识库文章 · 候选稿</title>
      </head>
      <body>
        <article data-doc="#{ARTICLE_ID}" data-draft="true">
          <h1>知识库发布回归文章</h1>
          <p class="legacy" data-temp="pending-cleanup">候选稿普通段落，含与旧成品同源的 #{OLD_PARAGRAPH_MARKER}，待 Loofah 规则替换修整。</p>
          <p>第二段：候选稿中的稳定段落。</p>
          <p>第三段：候选稿中的末尾段落。</p>
        </article>
      </body>
    </html>
  HTML

  V1_PARAGRAPH_MARKERS = [
    OLD_PARAGRAPH_MARKER,
    "公开读取必须继续从上一份完整成品取得内容",
    "旧成品的末尾段落完整无缺",
  ].freeze

  V2_REQUIRED_MARKERS = [
    NEW_PARAGRAPH_MARKER,
    "候选稿中的稳定段落",
    "候选稿中的末尾段落",
    "知识库发布回归文章",
  ].freeze

  class PublicationError < StandardError; end
  class CleaningStageFailed < PublicationError; end
  class ChecklistUnavailable < PublicationError; end
  class ChecklistRejected < PublicationError; end
  class ProductIncomplete < PublicationError; end

  FailureReport = Struct.new(
    :attempt_id, :kind, :error, :failed_stage, :completed_stages,
    :run_dir, :trace, :candidate_html, :candidate_doc,
    keyword_init: true
  )

  PublishResult = Struct.new(
    :attempt_id, :version, :run_dir, :ledger_records, :trace, :reread,
    keyword_init: true
  )

  # Raised after a failed attempt; the report carries the persisted state
  # and the live candidate document used for node-isolation checks.
  class PublishAttemptFailed < PublicationError
    attr_reader :report

    def initialize(report)
      @report = report
      super("publish attempt #{report.attempt_id} failed (#{report.kind}): " \
            "#{report.error.class}: #{report.error.message}")
    end
  end

  # Controllable approval-checklist double. Scripted outcomes are consumed in
  # order: :error simulates an unreadable checklist, :reject a refusal, a
  # Hash is returned as the checklist payload and a Proc is invoked. Every
  # fetch is recorded so call ordering and the restore can be asserted.
  class ApprovalChecklistDouble
    attr_reader :calls, :restored_count

    def initialize(script = [])
      @script = script.dup
      @calls = []
      @restored_count = 0
    end

    def program!(*outcomes)
      @script = outcomes.flatten
      self
    end

    def restore_approval!
      @restored_count += 1
      @script = [{ "approved" => true, "checklist" => "all-items-checked", "restored" => true }]
      self
    end

    def fetch(article_id)
      @calls << { article_id: article_id, at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ") }
      outcome = @script.shift
      outcome = { "approved" => true } if outcome.nil?
      case outcome
      when :error then raise ChecklistUnavailable, "approval checklist read failed (scripted)"
      when :reject then { "approved" => false, "reasons" => ["scripted rejection"] }
      when Proc then outcome.call
      else outcome
      end
    end
  end

  # Durable per-attempt stage ledger. A stage record is appended and flushed
  # to disk only after the stage block returns successfully; a stage that
  # raises leaves no record and later stages never run.
  class StageLedger
    attr_reader :dir, :records

    def initialize(dir)
      @dir = dir
      @path = File.join(dir, "ledger.json")
      @records = []
      FileUtils.mkdir_p(dir)
    end

    def complete!(stage_name)
      result = yield
      @records << { "stage" => stage_name, "completed_at" => Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ") }
      File.write(@path, JSON.pretty_generate(@records))
      result
    end

    def completed_names
      @records.map { |record| record["stage"] }
    end

    def self.load(dir)
      ledger = new(dir)
      path = File.join(dir, "ledger.json")
      ledger.instance_variable_set(:@records, JSON.parse(File.read(path))) if File.file?(path)
      ledger
    end
  end

  # File-backed publication store: local draft documents, versioned product
  # files, per-attempt run directories and an atomically replaced pointer.
  class PublicationStore
    attr_reader :root

    def initialize(root)
      @root = root
      %w[drafts products runs publish].each { |subdirectory| FileUtils.mkdir_p(File.join(root, subdirectory)) }
    end

    def draft_path(id) = File.join(root, "drafts", "#{id}.html")
    def write_draft(id, html) = File.write(draft_path(id), html)
    def read_draft(id) = File.read(draft_path(id))

    def product_path(version) = File.join(root, "products", "#{version}.html")

    def write_product(version, html)
      path = product_path(version)
      File.write("#{path}.tmp", html)
      File.rename("#{path}.tmp", path)
    end

    def read_product_file(version) = File.read(product_path(version))

    def product_sha256(version) = Digest::SHA256.file(product_path(version)).hexdigest

    def pointer_path = File.join(root, "publish", "current.json")

    def write_pointer!(version)
      payload = {
        "version" => version,
        "product" => File.join("products", "#{version}.html"),
        "sha256" => product_sha256(version),
        "switched_at" => Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
      }
      temporary_path = "#{pointer_path}.tmp"
      File.write(temporary_path, JSON.generate(payload))
      File.rename(temporary_path, pointer_path)
      payload
    end

    def read_pointer
      return nil unless File.file?(pointer_path)

      JSON.parse(File.read(pointer_path))
    end

    def current_version
      read_pointer&.fetch("version", nil)
    end

    def run_dir(attempt_id)
      directory = File.join(root, "runs", attempt_id)
      FileUtils.mkdir_p(directory)
      directory
    end

    def next_product_version
      versions = Dir.glob(File.join(root, "products", "v*.html")).map do |path|
        name = File.basename(path, ".html")
        match = name.match(/\Av(\d+)\z/)
        match ? match[1].to_i : 0
      end
      "v#{(versions.max || 0) + 1}"
    end
  end

  ProductView = Struct.new(:version, :raw_html, :document) do
    def paragraph_count
      document.css("p").length
    end

    def paragraph_texts
      document.css("p").map { |paragraph| paragraph.text.strip }
    end

    def text
      document.text
    end
  end

  # Shared fresh-from-disk parsing used by both read entries. Every read
  # re-parses the product file into a brand-new Loofah document.
  module ProductParsing
    def parse_product(store, version)
      raw_html = store.read_product_file(version)
      ProductView.new(version, raw_html, Loofah.html5_document(raw_html))
    end
  end

  # The online public read entry: always follows the publish pointer.
  class PublicPublicationReader
    include ProductParsing

    def read_current(store)
      pointer = store.read_pointer or raise PublicationError, "publish pointer is missing"
      parse_product(store, pointer["version"])
    end

    def read_version(store, version)
      parse_product(store, version)
    end
  end

  # A second read entry for recovery/archive inspection: pinned version,
  # resolving the old complete product independently of the publish path.
  class PublicationArchiveReader
    include ProductParsing

    def read_version(store, version)
      parse_product(store, version)
    end
  end

  # Full re-read completeness gate before the pointer may move.
  class CompletenessVerifier
    def verify!(view, expected_paragraph_count:, required_markers: [])
      if view.paragraph_count != expected_paragraph_count
        raise ProductIncomplete,
              "re-read product #{view.version} has #{view.paragraph_count} paragraphs, " \
              "expected #{expected_paragraph_count}"
      end

      missing = required_markers.reject { |marker| view.text.include?(marker) }
      unless missing.empty?
        raise ProductIncomplete,
              "re-read product #{view.version} is missing markers: #{missing.join(", ")}"
      end

      true
    end
  end

  # Verifier wrapper that records the pointer version observed while the
  # new product is being re-read and verified.
  class RereadPointerObserver
    attr_reader :pointer_versions_during_verify, :verify_count

    def initialize(store, inner = CompletenessVerifier.new)
      @store = store
      @inner = inner
      @pointer_versions_during_verify = []
      @verify_count = 0
    end

    def verify!(view, **options)
      @verify_count += 1
      @pointer_versions_during_verify << @store.current_version
      @inner.verify!(view, **options)
    end
  end

  # First Loofah stage: remove transient drafting attributes left on nodes.
  class StripTransientAttributesRule < Loofah::Scrubber
    def scrub(node)
      if node.element?
        node.remove_attribute("data-temp") if node.get_attribute("data-temp")
        node.remove_attribute("data-draft") if node.get_attribute("data-draft")
      end
      CONTINUE
    end
  end

  # The key regression rule: replace one ordinary paragraph with trimmed
  # content, then (when a fault is attached) fail inside the same traversal
  # after the replacement has already mutated the candidate.
  class ReplaceOrdinaryParagraphRule < Loofah::Scrubber
    attr_accessor :fault
    attr_reader :replacements

    def initialize(fault = nil)
      super()
      @fault = fault
      @replacements = 0
    end

    def scrub(node)
      if node.element? && node.name == "p" && node.text.include?(OLD_PARAGRAPH_MARKER)
        @replacements += 1
        node.content = "#{NEW_PARAGRAPH_MARKER} 这处普通段落已按 Loofah 修整规则替换。"
        @fault&.call
      end
      CONTINUE
    end
  end

  # A later rule that must never be skipped on the recovery rerun.
  class MarkParagraphsCleanedRule < Loofah::Scrubber
    attr_reader :marked_paragraphs

    def initialize
      super()
      @marked_paragraphs = 0
    end

    def scrub(node)
      if node.element? && node.name == "p"
        node.set_attribute("data-cleaned", "true")
        @marked_paragraphs += 1
      end
      CONTINUE
    end
  end

  NamedRule = Struct.new(:stage_name, :scrubber)

  World = Struct.new(
    :root, :store, :checklist, :pipeline, :events,
    :public_reader, :archive_reader, :replace_rule, :mark_rule,
    :observer,
    keyword_init: true
  ) do
    def cleanup
      FileUtils.remove_entry(root) if root && File.directory?(root)
    end
  end

  # Drives one publish attempt with the production ordering and the recovery
  # safeguards under test.
  class PublishPipeline
    attr_reader :store, :checklist, :rules, :verifier, :events

    def initialize(store:, checklist:, rules:, verifier: CompletenessVerifier.new, events: [])
      @store = store
      @checklist = checklist
      @rules = rules
      @verifier = verifier
      @events = events
    end

    def publish!(article_id:, draft_id:, expected_paragraph_count:, required_markers:)
      attempt_id = "attempt-#{Time.now.utc.strftime("%Y%m%d%H%M%S")}-#{SecureRandom.hex(3)}"
      run_dir = @store.run_dir(attempt_id)
      ledger = StageLedger.new(run_dir)
      trace = []
      emit(:attempt_started, attempt_id, run_dir: run_dir)

      # Each attempt parses the LOCAL DRAFT from disk into a fresh Loofah
      # document; the published product is never used as the candidate.
      candidate = Loofah.html5_document(@store.read_draft(draft_id))

      begin
        run_cleaning(candidate, ledger, trace, attempt_id)
      rescue StandardError => cleaning_error
        report = persist_failure!(
          run_dir, attempt_id, :cleaning_failed, cleaning_error, ledger, trace, candidate
        )
        emit(:attempt_failed, attempt_id, kind: :cleaning_failed)
        raise PublishAttemptFailed.new(report)
      end

      begin
        approval = @checklist.fetch(article_id)
        approved = approval.is_a?(Hash) ? approval["approved"] : approval
        raise ChecklistRejected, "checklist did not approve #{article_id}: #{approval.inspect}" unless approved
      rescue ChecklistUnavailable, ChecklistRejected => checklist_error
        report = persist_failure!(
          run_dir, attempt_id, :checklist_failed, checklist_error, ledger, trace, candidate
        )
        emit(:attempt_failed, attempt_id, kind: :checklist_failed)
        raise PublishAttemptFailed.new(report)
      end

      version = @store.next_product_version
      @store.write_product(version, candidate.to_html)
      emit(:product_written, attempt_id, version: version)

      reread = PublicationArchiveReader.new.read_version(@store, version)
      begin
        @verifier.verify!(
          reread,
          expected_paragraph_count: expected_paragraph_count,
          required_markers: required_markers
        )
      rescue StandardError => verification_error
        report = persist_failure!(
          run_dir, attempt_id, :product_verification_failed, verification_error,
          ledger, trace, candidate, version: version
        )
        emit(:product_reread_failed, attempt_id, version: version, error: verification_error.class.name)
        emit(:attempt_failed, attempt_id, kind: :product_verification_failed)
        raise PublishAttemptFailed.new(report)
      end
      emit(:product_reread_verified, attempt_id, version: version, paragraph_count: reread.paragraph_count)

      @store.write_pointer!(version)
      emit(:pointer_switched, attempt_id, version: version)

      PublishResult.new(
        attempt_id: attempt_id,
        version: version,
        run_dir: run_dir,
        ledger_records: ledger.records.dup,
        trace: trace.dup,
        reread: reread
      )
    end

    private

    def run_cleaning(candidate, ledger, trace, attempt_id)
      @rules.each do |rule|
        name = rule.stage_name
        trace << { attempt_id: attempt_id, stage: name, event: :started }
        begin
          ledger.complete!(name) { candidate.scrub!(rule.scrubber) }
        rescue StandardError => stage_error
          trace << { attempt_id: attempt_id, stage: name, event: :raised, error: stage_error.class.name }
          raise
        end
        trace << { attempt_id: attempt_id, stage: name, event: :completed }
        emit(:stage_completed, attempt_id, stage: name)
      end
    end

    def persist_failure!(run_dir, attempt_id, kind, error, ledger, trace, candidate, version: nil)
      candidate_html = candidate.to_html
      File.write(File.join(run_dir, "failed_candidate.html"), candidate_html)

      failed_stage = trace.find { |entry| entry[:event] == :raised }&.dig(:stage)
      metadata = {
        "attempt_id" => attempt_id,
        "kind" => kind.to_s,
        "error_class" => error.class.name,
        "error_message" => error.message,
        "failed_stage" => failed_stage,
        "completed_stages" => ledger.completed_names,
        "trace" => trace.map { |entry| entry.transform_keys(&:to_s) },
        "version" => version,
        "saved_at" => Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
      }
      File.write(File.join(run_dir, "failure.json"), JSON.pretty_generate(metadata))
      File.write(File.join(run_dir, "run.json"), JSON.pretty_generate(metadata))

      FailureReport.new(
        attempt_id: attempt_id,
        kind: kind.to_s,
        error: error,
        failed_stage: failed_stage,
        completed_stages: ledger.completed_names.dup,
        run_dir: run_dir,
        trace: trace.dup,
        candidate_html: candidate_html,
        candidate_doc: candidate
      )
    end

    def emit(event, attempt_id, **details)
      @events << { event: event, attempt_id: attempt_id,
                  at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ") }.merge(details)
    end
  end

  class PublicationRecoveryTest < Loofah::TestCase
    def build_world(fault: nil, verifier: nil, checklist_script: [{ "approved" => true }])
      root = Dir.mktmpdir("loofah-publish-recovery-")
      store = PublicationStore.new(root)
      store.write_draft(DRAFT_ID, DRAFT_V2_HTML)
      store.write_product("v1", V1_PRODUCT_HTML)
      store.write_pointer!("v1")

      checklist = ApprovalChecklistDouble.new(checklist_script)
      replace_rule = ReplaceOrdinaryParagraphRule.new(fault)
      mark_rule = MarkParagraphsCleanedRule.new
      strip_rule = StripTransientAttributesRule.new
      rules = [
        NamedRule.new("strip_transient_attributes", strip_rule),
        NamedRule.new("replace_ordinary_paragraph", replace_rule),
        NamedRule.new("finish_paragraph_trim", mark_rule),
      ]

      observer = nil
      pipeline_verifier = verifier
      if pipeline_verifier.nil?
        observer = RereadPointerObserver.new(store)
        pipeline_verifier = observer
      end

      events = []
      pipeline = PublishPipeline.new(
        store: store,
        checklist: checklist,
        rules: rules,
        verifier: pipeline_verifier,
        events: events
      )

      World.new(
        root: root,
        store: store,
        checklist: checklist,
        pipeline: pipeline,
        events: events,
        public_reader: PublicPublicationReader.new,
        archive_reader: PublicationArchiveReader.new,
        replace_rule: replace_rule,
        mark_rule: mark_rule,
        observer: observer
      )
    end

    def with_world(**options)
      world = build_world(**options)
      yield(world)
    ensure
      world&.cleanup
    end

    def assert_product_complete(view, version:, markers:, paragraph_count:)
      assert_equal(version, view.version, "reader should resolve #{version}")
      assert_equal(paragraph_count, view.paragraph_count,
                   "#{version} should retain #{paragraph_count} ordinary paragraphs")
      markers.each do |marker|
        assert_includes(view.text, marker, "#{version} must still contain #{marker}")
      end
    end

    LIFECYCLE_EVENTS = %i[
      attempt_started product_written product_reread_verified
      product_reread_failed pointer_switched
    ].freeze

    def event_types(world, attempt_id)
      world.events
           .select { |entry| entry[:attempt_id] == attempt_id && LIFECYCLE_EVENTS.include?(entry[:event]) }
           .map { |entry| entry[:event] }
    end

    def publish_candidate(world)
      world.pipeline.publish!(
        article_id: ARTICLE_ID,
        draft_id: DRAFT_ID,
        expected_paragraph_count: 3,
        required_markers: V2_REQUIRED_MARKERS
      )
    end

    describe "failure recovery for the knowledge-base publish sequence" do
      it "runs the scripted incident end to end and restores the last good product" do
        with_world do |world|
          store = world.store
          v1_sha256 = store.product_sha256("v1")

          # Phase 1: the replacement rule edits one ordinary paragraph and
          # then fails inside the Loofah traversal. The checklist double is
          # also scripted unhealthy for the incident window.
          world.replace_rule.fault = lambda do
            raise CleaningStageFailed, "injected failure right after replacing the ordinary paragraph"
          end
          world.checklist.program!(:error)

          first_failure = assert_raises(PublishAttemptFailed) { publish_candidate(world) }
          report1 = first_failure.report

          assert_equal("cleaning_failed", report1.kind)
          assert_instance_of(CleaningStageFailed, report1.error)
          assert_equal("replace_ordinary_paragraph", report1.failed_stage)

          # The publish pointer never leaves v1, and both read entries
          # re-parse the complete previous product at this checkpoint.
          assert_equal("v1", store.current_version)
          assert_equal(v1_sha256, store.product_sha256("v1"))

          public_v1 = world.public_reader.read_current(store)
          assert_product_complete(public_v1, version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3)

          archive_v1 = world.archive_reader.read_version(store, "v1")
          assert_product_complete(archive_v1, version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3)

          # Completed stages and the failed candidate state were saved, and
          # the ledger contains only stages that actually finished.
          ledger1 = StageLedger.load(report1.run_dir)
          assert_equal(["strip_transient_attributes"], ledger1.completed_names)

          failure_metadata = JSON.parse(File.read(File.join(report1.run_dir, "failure.json")))
          assert_equal("cleaning_failed", failure_metadata["kind"])
          assert_equal(["strip_transient_attributes"], failure_metadata["completed_stages"])
          assert_equal("replace_ordinary_paragraph", failure_metadata["failed_stage"])

          saved_candidate_path = File.join(report1.run_dir, "failed_candidate.html")
          assert(File.file?(saved_candidate_path), "failed candidate state must be saved")
          saved_candidate1 = File.read(saved_candidate_path)
          assert_includes(saved_candidate1, NEW_PARAGRAPH_MARKER,
                          "saved failed candidate must retain the partial paragraph edit")
          refute_includes(saved_candidate1, OLD_PARAGRAPH_MARKER)

          saved_rerender = Loofah.html5_document(saved_candidate1)
          assert_equal(3, saved_rerender.css("p").length)
          assert_includes(saved_rerender.text, NEW_PARAGRAPH_MARKER)

          # Trace ordering: stage one completed, the replacement stage started
          # and raised, and the later stage never started.
          strip_trace = report1.trace.select do |entry|
            entry[:stage] == "strip_transient_attributes"
          end
          assert_equal(%i[started completed], strip_trace.map { |entry| entry[:event] })
          replace_trace = report1.trace.select do |entry|
            entry[:stage] == "replace_ordinary_paragraph"
          end
          assert_equal(%i[started raised], replace_trace.map { |entry| entry[:event] })
          refute(report1.trace.any? { |entry| entry[:stage] == "finish_paragraph_trim" })
          assert_equal(1, world.replace_rule.replacements)
          assert_equal(0, world.mark_rule.marked_paragraphs)

          # The failed candidate tree is isolated from the old product:
          # mutate every candidate paragraph and re-read the old product.
          old_document = archive_v1.document
          candidate_document = report1.candidate_doc
          refute_same(old_document, candidate_document)
          candidate_document.css("p").each_with_index do |paragraph, index|
            paragraph.content = "#{MUTATION_PREFIX}#{index}"
          end
          assert_includes(old_document.to_html, OLD_PARAGRAPH_MARKER)
          refute_includes(old_document.to_html, MUTATION_PREFIX)

          assert_equal(v1_sha256, store.product_sha256("v1"))
          reread_v1 = world.public_reader.read_current(store)
          assert_product_complete(reread_v1, version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3)
          assert_equal(V1_PRODUCT_HTML, reread_v1.raw_html)

          # Phase 2: the rule now completes and the cleaner has transformed
          # the candidate; the subsequent checklist read fails.
          world.replace_rule.fault = nil
          world.checklist.program!(:error)

          second_failure = assert_raises(PublishAttemptFailed) { publish_candidate(world) }
          report2 = second_failure.report
          assert_equal("checklist_failed", report2.kind)
          assert_instance_of(ChecklistUnavailable, report2.error)

          ledger2 = StageLedger.load(report2.run_dir)
          assert_equal(
            %w[strip_transient_attributes replace_ordinary_paragraph finish_paragraph_trim],
            ledger2.completed_names
          )
          saved_candidate2 = File.read(File.join(report2.run_dir, "failed_candidate.html"))
          assert_includes(saved_candidate2, NEW_PARAGRAPH_MARKER)

          assert_equal(1, world.checklist.calls.length, "checklist is read once per reached attempt")
          assert_equal(ARTICLE_ID, world.checklist.calls.first[:article_id])

          assert_equal("v1", store.current_version)
          assert_equal(v1_sha256, store.product_sha256("v1"))
          assert_product_complete(
            world.archive_reader.read_version(store, "v1"),
            version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3
          )

          # Phase 3: restore the checklist and rerun the candidate from the
          # original local draft; no unfinished rule may be skipped.
          world.checklist.restore_approval!
          assert_equal(1, world.checklist.restored_count)

          result = publish_candidate(world)

          assert_equal("v2", result.version)
          assert_equal("v2", store.current_version)
          assert_equal(2, world.checklist.calls.length)
          assert_equal(ARTICLE_ID, world.checklist.calls.first[:article_id])
          assert_equal(ARTICLE_ID, world.checklist.calls.last[:article_id])

          ledger3 = StageLedger.load(result.run_dir)
          assert_equal(
            %w[strip_transient_attributes replace_ordinary_paragraph finish_paragraph_trim],
            ledger3.completed_names
          )
          assert_equal(
            %i[started completed started completed started completed],
            result.trace.map { |entry| entry[:event] },
            "the recovery rerun must start and finish every rule in order"
          )

          # The previously failing rule applied its replacement once per
          # attempt that reached it (phases 1, 2 and 3), and the final rule
          # ran in phases 2 and 3 marking all three paragraphs each time.
          assert_equal(3, world.replace_rule.replacements)
          assert_equal(6, world.mark_rule.marked_paragraphs)
          assert_equal(DRAFT_V2_HTML, store.read_draft(DRAFT_ID), "the source draft must never be mutated")

          # Pointer ordering: during the full re-read verification the pointer
          # still resolved to v1; the switch event is the last event of the
          # successful attempt and follows verification.
          assert_equal(["v1"], world.observer.pointer_versions_during_verify)
          assert_equal(1, world.observer.verify_count)
          assert_equal(
            %i[attempt_started product_written product_reread_verified pointer_switched],
            event_types(world, result.attempt_id)
          )

          pointer = store.read_pointer
          assert_equal("v2", pointer["version"])
          assert_equal(store.product_sha256("v2"), pointer["sha256"])

          # Public reads now serve the new complete product ...
          public_v2 = world.public_reader.read_current(store)
          assert_product_complete(public_v2, version: "v2", markers: V2_REQUIRED_MARKERS, paragraph_count: 3)
          assert_equal(
            3, public_v2.document.css("p[data-cleaned='true']").length,
            "the last Loofah rule must have run in the published candidate"
          )

          # ... while the previous complete product remains fully readable
          # through the archive entry and its bytes are untouched.
          archive_v1_after = world.archive_reader.read_version(store, "v1")
          assert_product_complete(archive_v1_after, version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3)
          assert_equal(v1_sha256, store.product_sha256("v1"))
        end
      end

      it "does not move the pointer when the new product fails the full re-read check" do
        failing_verifier = Class.new do
          def verify!(_view, **_options)
            raise ProductIncomplete, "scripted failure while re-reading the new product"
          end
        end.new

        with_world(verifier: failing_verifier) do |world|
          store = world.store
          v1_sha256 = store.product_sha256("v1")

          failure = assert_raises(PublishAttemptFailed) { publish_candidate(world) }
          report = failure.report

          assert_equal("product_verification_failed", report.kind)
          assert_instance_of(ProductIncomplete, report.error)

          # The new product file was written for inspection, but the pointer
          # stays on the last complete product.
          assert(File.file?(store.product_path("v2")))
          assert_equal("v1", store.current_version)
          assert_equal(v1_sha256, store.product_sha256("v1"))
          assert_equal("v1", JSON.parse(File.read(store.pointer_path))["version"])

          types = event_types(world, report.attempt_id)
          assert_equal(%i[attempt_started product_written product_reread_failed], types)
          refute_includes(types, :pointer_switched)

          assert_product_complete(
            world.public_reader.read_current(store),
            version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3
          )

          # A later attempt with a healthy verifier recovers: the orphan v2
          # file is never overwritten, so the new complete product is v3 and
          # the pointer moves only after its own re-read verification.
          healthy_pipeline = PublishPipeline.new(
            store: store,
            checklist: world.checklist,
            rules: world.pipeline.rules,
            events: world.events
          )
          recovery = healthy_pipeline.publish!(
            article_id: ARTICLE_ID,
            draft_id: DRAFT_ID,
            expected_paragraph_count: 3,
            required_markers: V2_REQUIRED_MARKERS
          )

          assert_equal("v3", recovery.version)
          assert_equal("v3", store.current_version)
          assert_equal(
            %i[attempt_started product_written product_reread_verified pointer_switched],
            event_types(world, recovery.attempt_id)
          )
          assert_product_complete(
            world.public_reader.read_current(store),
            version: "v3", markers: V2_REQUIRED_MARKERS, paragraph_count: 3
          )
          assert_product_complete(
            world.archive_reader.read_version(store, "v1"),
            version: "v1", markers: V1_PARAGRAPH_MARKERS, paragraph_count: 3
          )
        end
      end

      it "keeps a failed candidate's nodes disjoint from the last complete product" do
        with_world do |world|
          store = world.store
          world.replace_rule.fault = lambda do
            raise CleaningStageFailed, "rule fails after the paragraph replacement"
          end

          failure = assert_raises(PublishAttemptFailed) { publish_candidate(world) }
          report = failure.report

          old_view = world.archive_reader.read_version(store, "v1")
          old_document = old_view.document
          candidate_document = report.candidate_doc

          refute_same(old_document, candidate_document)
          assert_equal("v1", old_view.version)
          assert_includes(old_document.text, OLD_PARAGRAPH_MARKER)
          assert_includes(candidate_document.text, NEW_PARAGRAPH_MARKER)
          refute_includes(candidate_document.text, OLD_PARAGRAPH_MARKER)

          # Mutating the live failed candidate must not be visible through
          # either publishing read entry, which re-parse the v1 file.
          candidate_document.css("p").each_with_index do |paragraph, index|
            paragraph.content = "#{MUTATION_PREFIX}#{index}"
          end

          public_view = world.public_reader.read_current(store)
          archive_view = world.archive_reader.read_version(store, "v1")
          assert_equal(V1_PRODUCT_HTML, public_view.raw_html)
          assert_equal(V1_PRODUCT_HTML, archive_view.raw_html)
          assert_includes(public_view.text, OLD_PARAGRAPH_MARKER)
          refute_includes(public_view.text, MUTATION_PREFIX)
          assert_includes(archive_view.text, OLD_PARAGRAPH_MARKER)
          refute_includes(archive_view.text, MUTATION_PREFIX)
          assert_includes(old_document.to_html, OLD_PARAGRAPH_MARKER)
          refute_includes(old_document.to_html, MUTATION_PREFIX)

          # The persisted failure snapshot is an independent serialized
          # state that can be re-parsed without touching the product store.
          snapshot = Loofah.html5_document(report.candidate_html)
          assert_equal(3, snapshot.css("p").length)
          assert_includes(snapshot.text, NEW_PARAGRAPH_MARKER)
        end
      end
    end
  end
end
