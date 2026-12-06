#!/usr/bin/env ruby
# frozen_string_literal: true

# Media-type evidence audit for Shrine attachment restoration.
#
# This executable scenario reproduces the forensic question from
# FB-20261207-WORK-58603:
#
#   * the saved `mime_type` metadata is produced at intake by
#     Shrine#upload -> get_metadata -> extract_metadata;
#   * the determine_mime_type plugin replaces the header-only extraction with a
#     content analyzer that actually reads the current IO bytes;
#   * restore_cached_data re-runs metadata extraction against the file that is
#     currently in local cache storage when an old record is restored;
#   * a stored media-type string alone is not proof of detection, so every
#     observed value is bound to an attachment version (storage id + SHA-256);
#   * a verified original `report.png` is reconciled with a same-named
#     replacement whose detector double returns no result once; the report
#     re-checks the original evidence independently and keeps the client
#     self-declared type separate from the detected conclusion.
#
# Run from the repository root with the feedback bundle:
#
#   .feedback/bundle-env exec ruby -Ilib audit/media_type_evidence_audit.rb
#
# It exits 0 when every audit check passes and 1 otherwise. `--json PATH`
# additionally writes the machine-readable report.

require "shrine"
require "shrine/plugins/determine_mime_type"
require "shrine/plugins/restore_cached_data"
require "shrine/storage/file_system"

require "digest"
require "fileutils"
require "json"
require "stringio"
require "tmpdir"
require "zlib"

module MediaTypeEvidenceAudit
  module Fixtures
    module_function

    # A valid 1x1 RGBA PNG with an arbitrary pixel color, built with stdlib
    # only so the audit needs no image gems.
    def png(r, g, b)
      signature = "\x89PNG\r\n\x1a\n".b
      ihdr = [1, 1, 8, 6, 0, 0, 0].pack("NNCCCCC")
      scanline = [0, r, g, b, 255].pack("CCCCC")
      idat = Zlib.deflate(scanline)

      chunk = lambda do |type, data|
        [data.bytesize].pack("N") + type.b + data + [Zlib.crc32(type.b + data)].pack("N")
      end

      (signature +
        chunk.call("IHDR", ihdr) +
        chunk.call("IDAT", idat) +
        chunk.call("IEND", "")).force_encoding(Encoding::ASCII_8BIT)
    end

    def replacement_text
      "This upload is named report.png and declares image/png, " \
        "but its bytes are plain text, not a PNG.\n".b
    end
  end

  # Collects the observable evidence trail of one audit run.
  class EvidenceLedger
    attr_reader :detector_calls, :storage_opens, :value_reads, :version_binds,
                :checks, :logger_lines

    def initialize
      @detector_calls = []
      @storage_opens  = []
      @value_reads    = []
      @version_binds   = []
      @checks         = []
      @logger_lines   = []
      @seq            = 0
    end

    def next_seq
      @seq += 1
    end

    def record_detector_call(entry)
      entry[:seq] = next_seq unless entry.key?(:seq)
      @detector_calls << entry
      entry
    end

    def record_storage_open(entry)
      entry[:seq] = next_seq unless entry.key?(:seq)
      @storage_opens << entry
      entry
    end

    def record_value_read(entry)
      entry[:seq] = next_seq unless entry.key?(:seq)
      @value_reads << entry
      entry
    end

    def record_version_bind(entry)
      @version_binds << entry
      entry
    end

    def record_log_line(line)
      @logger_lines << line
    end

    def check(name, passed, detail = nil)
      @checks << { name: name, passed: !!passed, detail: detail }
      passed
    end

    def ok?
      @checks.all? { |check| check[:passed] }
    end

    def failed_checks
      @checks.reject { |check| check[:passed] }
    end

    def to_h
      {
        ok: ok?,
        checks: @checks,
        detector_calls: @detector_calls,
        storage_opens: @storage_opens,
        value_reads: @value_reads,
        version_binds: @version_binds,
        logger_lines: @logger_lines,
      }
    end
  end

  # Minimal logger stand-in that captures Shrine warnings emitted by the
  # header-only extraction path.
  class CapturedLogger
    def initialize(ledger)
      @ledger = ledger
    end

    def warn(message)
      @ledger.record_log_line(message.to_s)
    end

    def info(message)
      @ledger.record_log_line(message.to_s)
    end

    def debug(message)
      @ledger.record_log_line(message.to_s)
    end
  end

  # FileSystem storage that records every #open, which is the moment Shrine
  # hands the detector the bytes of the file currently in local cache.
  class AuditedFileSystem < Shrine::Storage::FileSystem
    def initialize(directory, ledger:, label:, **options)
      @ledger = ledger
      @label  = label
      super(directory, **options)
    end

    def open(id, **options)
      full_path = path(id).to_s
      @ledger.record_storage_open(
        label: @label,
        id: id,
        path: full_path,
      )
      super
    end
  end

  # The detection double ("检测替身") used by the audit uploader.
  #
  # Every invocation is recorded with the IO class, the bytes actually read,
  # their SHA-256 and the real `file` magic conclusion computed from those
  # bytes. A target may be scripted with a queue of stub results; a `nil`
  # entry models a detector call that finishes without a result.
  class RecordingDetector
    attr_writer :target

    def initialize(ledger)
      @ledger = ledger
      @target = :default
      @scripts = {}
      @file_analyzer = Shrine::Plugins::DetermineMimeType::MimeTypeAnalyzer.new(:file)
    end

    def script(target, results)
      @scripts[target] = Array(results)
    end

    def call(io, _options = {})
      bytes = read_bytes(io)
      sha256 = Digest::SHA256.hexdigest(bytes)
      magic_type = magic_conclusion(bytes)

      queue = @scripts[@target]
      scripted = !queue.nil? && !queue.empty?
      stub_result = scripted ? queue.shift : nil
      returned = scripted ? stub_result : magic_type

      @ledger.record_detector_call(
        target: @target.to_s,
        io_class: io.class.name,
        underlying_path: underlying_path(io),
        byte_size: bytes.bytesize,
        sha256: sha256,
        magic_type: magic_type,
        scripted: scripted,
        stub_result: stub_result,
        returned: returned,
        completed: true,
        error: nil,
      )

      returned
    rescue StandardError => error
      @ledger.record_detector_call(
        target: @target.to_s,
        io_class: io&.class&.name,
        byte_size: 0,
        sha256: nil,
        magic_type: nil,
        scripted: false,
        stub_result: nil,
        returned: nil,
        completed: false,
        error: "#{error.class}: #{error.message}",
      )
      raise
    ensure
      io.rewind if io.respond_to?(:rewind)
    end

    private

    def read_bytes(io)
      content = io.read
      content = content.to_s
      content.force_encoding(Encoding::ASCII_8BIT) unless content.encoding == Encoding::ASCII_8BIT
      content
    end

    def magic_conclusion(bytes)
      @file_analyzer.call(StringIO.new(bytes))
    rescue StandardError => error
      "magic-error:#{error.class}"
    end

    def underlying_path(io)
      return io.path if io.respond_to?(:path) && !io.is_a?(Shrine::UploadedFile)

      if io.is_a?(Shrine::UploadedFile)
        inner = io.instance_variable_get(:@io)
        return inner.path if inner.respond_to?(:path)
      end

      nil
    end
  end

  # Incoming upload representation carrying the client-supplied media type
  # (the multipart Content-Type / Rack upload content_type).
  class DeclaredUploadIO < StringIO
    attr_reader :original_filename, :content_type

    def initialize(content, filename:, content_type: nil)
      super(content)
      @original_filename = filename
      @content_type = content_type
    end
  end

  # Binds one saved media-type observation to one concrete attachment version.
  class VersionBinding
    attr_accessor :tag, :act, :version_tag, :display_name, :storage_key,
                  :file_id, :disk_path, :content_sha256, :byte_size,
                  :declared_type, :intake_detected, :saved_mime_type,
                  :record_json, :restored_mime_type, :restored_id,
                  :restore_open_ids, :restore_detector_seqs,
                  :recheck_type, :recheck_sha256, :recheck_call_seq,
                  :evidence_status, :reads

    def initialize(attributes)
      attributes.each { |key, value| public_send(:"#{key}=", value) }
      @restore_open_ids = []
      @restore_detector_seqs = []
      @reads = []
    end

    def read(field, value, source, ledger)
      entry = {
        binding: tag,
        field: field,
        value: value,
        source: source,
      }
      @reads << entry
      ledger.record_value_read(entry)
      entry
    end

    def to_h
      {
        tag: tag,
        act: act,
        version: version_tag,
        display_name: display_name,
        storage: storage_key,
        id: file_id,
        disk_path: disk_path,
        sha256: content_sha256,
        byte_size: byte_size,
        declared_type: declared_type,
        intake_detected_type: intake_detected,
        saved_mime_type: saved_mime_type,
        restored_mime_type: restored_mime_type,
        restored_id: restored_id,
        restore_open_ids: restore_open_ids,
        restore_detector_seqs: restore_detector_seqs,
        report_recheck_type: recheck_type,
        report_recheck_sha256: recheck_sha256,
        report_recheck_call_seq: recheck_call_seq,
        evidence_status: evidence_status,
        reads: reads,
      }
    end
  end

  # Runs the complete three-act audit against real local FileSystem storage.
  class Scenario
    attr_reader :vault_root, :ledger, :detector, :audit_shrine, :header_shrine,
                :bindings, :captured_logger

    def initialize(vault_root:)
      @vault_root = File.expand_path(vault_root)
      FileUtils.mkdir_p(@vault_root)
      @ledger = EvidenceLedger.new
      @detector = RecordingDetector.new(@ledger)
      @bindings = {}
      build_uploaders
    end

    def run
      previous_logger = Shrine.logger
      @captured_logger = CapturedLogger.new(@ledger)
      Shrine.logger = @captured_logger
      begin
        run_header_channel_probe
        run_two_cached_attachments
        run_reconciliation
      ensure
        Shrine.logger = previous_logger
      end
      evaluate
      self
    end

    def report_hash
      {
        vault_root: @vault_root,
        ledger: @ledger.to_h,
        bindings: @bindings.values.map(&:to_h),
      }
    end

    private

    def build_uploaders
      cache = AuditedFileSystem.new(
        File.join(@vault_root, "cache"), ledger: @ledger, label: "cache",
      )
      store = AuditedFileSystem.new(
        File.join(@vault_root, "store"), ledger: @ledger, label: "store",
      )

      @audit_shrine = Class.new(Shrine)
      @audit_shrine.storages[:cache] = cache
      @audit_shrine.storages[:store] = store
      @audit_shrine.plugin :determine_mime_type, analyzer: @detector
      @audit_shrine.plugin :restore_cached_data

      @header_shrine = Class.new(Shrine)
      @header_shrine.storages[:cache] =
        Shrine::Storage::FileSystem.new(File.join(@vault_root, "header-cache"))
      @header_shrine.storages[:store] =
        Shrine::Storage::FileSystem.new(File.join(@vault_root, "header-store"))
    end

    # Section [2]: without the content analyzer the saved mime_type is the
    # client-declared Content-Type, with Shrine's own warning.
    def run_header_channel_probe
      io = DeclaredUploadIO.new(
        Fixtures.replacement_text,
        filename: "declared.png",
        content_type: "image/png",
      )
      attacher = @header_shrine::Attacher.new(cache: :cache, store: :store)
      attacher.attach(io, storage: :cache)

      saved = attacher.file.metadata["mime_type"]
      warning = @ledger.logger_lines.join("\n")

      @ledger.check(
        "act0.header_only_persists_declared_type",
        saved == "image/png",
        "core extract_mime_type stored #{saved.inspect} from the Content-Type header",
      )
      @ledger.check(
        "act0.header_channel_warns_about_untrusted_type",
        warning.include?("Content-Type"),
        warning.lines.find { |line| line.include?("mime_type") }&.strip,
      )
      @ledger.check(
        "act0.header_probe_bytes_are_not_png",
        !Fixtures.replacement_text.start_with?("\x89PNG".b),
        "the same bytes are plain text while the declared type is image/png",
      )
    end

    # Section [3]: two distinct local cached attachments that display the same
    # type. Restore their persisted old metadata through restore_cached_data
    # and record the version each value is bound to.
    def run_two_cached_attachments
      alpha = intake_cached(
        tag: "B1-alpha", act: 2,
        content: Fixtures.png(220, 40, 40),
        filename: "alpha.png", declared: "image/png",
        intake_target: "b1-intake",
      )
      beta = intake_cached(
        tag: "B2-beta", act: 2,
        content: Fixtures.png(40, 70, 220),
        filename: "beta.png", declared: "image/png",
        intake_target: "b2-intake",
      )

      restore_old_record(alpha, restore_target: "b1-restore")
      restore_old_record(beta, restore_target: "b2-restore")

      @ledger.check(
        "act2.two_attachments_display_same_type",
        alpha.restored_mime_type == "image/png" && beta.restored_mime_type == "image/png",
        "restored values: B1=#{alpha.restored_mime_type.inspect}, B2=#{beta.restored_mime_type.inspect}",
      )
      @ledger.check(
        "act2.two_versions_are_distinct",
        alpha.file_id != beta.file_id && alpha.content_sha256 != beta.content_sha256,
        "ids=#{alpha.file_id} / #{beta.file_id}; sha distinct=#{alpha.content_sha256 != beta.content_sha256}",
      )

      [alpha, beta].each do |binding|
        restore_calls = @ledger.detector_calls.select do |call|
          binding.restore_detector_seqs.include?(call[:seq])
        end
        current_open = @ledger.storage_opens.find do |event|
          binding.restore_open_ids.include?(event[:id]) && event[:label] == "cache"
        end
        detector_call = restore_calls.last

        @ledger.check(
          "act2.#{binding.tag}.detector_opened_current_file",
          !current_open.nil? && current_open[:id] == binding.file_id,
          "storage open id=#{current_open&.dig(:id).inspect} path=#{current_open&.dig(:path)}",
        )
        @ledger.check(
          "act2.#{binding.tag}.detector_read_current_bytes",
          detector_call && detector_call[:sha256] == binding.content_sha256 &&
            detector_call[:byte_size] == binding.byte_size,
          "detector sha=#{detector_call&.dig(:sha256)[0, 12]} binding sha=#{binding.content_sha256[0, 12]}",
        )
        @ledger.check(
          "act2.#{binding.tag}.detection_completed",
          detector_call&.dig(:completed) == true && detector_call[:error].nil? &&
            detector_call[:returned] == "image/png",
          "returned=#{detector_call&.dig(:returned).inspect} magic=#{detector_call&.dig(:magic_type).inspect}",
        )
        last_read = binding.reads.last
        @ledger.check(
          "act2.#{binding.tag}.last_read_value_is_redetected_type",
          last_read && last_read[:value] == "image/png" &&
            last_read[:source].include?("restore"),
          "last read=#{last_read&.dig(:value).inspect} via #{last_read&.dig(:source)}",
        )
      end
    end

    # Section [4]: reconcile the verified original report.png with a
    # same-named replacement. The replacement's restore detector double is
    # scripted to return no result once; the report then re-checks the
    # original evidence and independently probes the replacement bytes.
    def run_reconciliation
      original = intake_cached(
        tag: "C1-original", act: 3,
        content: Fixtures.png(30, 160, 90),
        filename: "report.png", declared: "image/png",
        intake_target: "c-orig-intake",
      )
      replacement = intake_cached(
        tag: "C2-replacement", act: 3,
        content: Fixtures.replacement_text,
        filename: "report.png", declared: "image/png",
        intake_target: "c-repl-intake",
      )

      # The replacement's detection double has exactly one no-result call,
      # delivered while restoring its old metadata through the real plugin.
      @detector.script("c-repl-restore", [nil])
      restore_old_record(replacement, restore_target: "c-repl-restore")

      nil_call = @ledger.detector_calls.find { |call| call[:target] == "c-repl-restore" }
      @ledger.check(
        "act3.replacement_stub_has_one_no_result_call",
        nil_call && nil_call[:scripted] && nil_call[:returned].nil? &&
          nil_call[:completed] == true,
        "call seq=#{nil_call&.dig(:seq)} stub=#{nil_call&.dig(:stub_result).inspect} " \
          "magic_from_bytes=#{nil_call&.dig(:magic_type).inspect}",
      )
      @ledger.check(
        "act3.no_result_refreshed_metadata_to_nil",
        replacement.restored_mime_type.nil?,
        "restore merge wrote restored mime_type=#{replacement.restored_mime_type.inspect} " \
          "(the previously saved intake value was #{replacement.saved_mime_type.inspect})",
      )

      # The report re-checks the VERIFIED ORIGINAL first, after the nil call.
      recheck(original, recheck_target: "c-orig-recheck")
      recheck(replacement, recheck_target: "c-repl-recheck")

      original_nil_seq = nil_call[:seq]
      @ledger.check(
        "act3.original_evidence_recheck_after_nil",
        original.recheck_type == "image/png" &&
          original.recheck_call_seq > original_nil_seq &&
          original.recheck_sha256 == original.content_sha256,
        "original recheck seq=#{original.recheck_call_seq} type=#{original.recheck_type.inspect} " \
          "sha_match=#{original.recheck_sha256 == original.content_sha256}",
      )
      @ledger.check(
        "act3.original_evidence_file_still_on_disk",
        File.file?(original.disk_path) && File.size(original.disk_path) == original.byte_size,
        original.disk_path,
      )
      original_open = @ledger.storage_opens.find do |event|
        event[:id] == original.file_id && event[:seq] >= original.recheck_call_seq - 1
      end
      @ledger.check(
        "act3.original_recheck_opened_its_own_version",
        !original_open.nil?,
        "storage open for original id #{original.file_id} at seq #{original_open&.dig(:seq)}",
      )

      @ledger.check(
        "act3.same_display_name_but_distinct_versions",
        original.display_name == "report.png" && replacement.display_name == "report.png" &&
          original.file_id != replacement.file_id &&
          original.content_sha256 != replacement.content_sha256,
        "name=report.png ids=#{original.file_id} vs #{replacement.file_id}",
      )
      @ledger.check(
        "act3.replacement_declared_differs_from_detected",
        replacement.declared_type == "image/png" &&
          replacement.intake_detected == "text/plain" &&
          replacement.recheck_type == "text/plain" &&
          replacement.recheck_sha256 == replacement.content_sha256,
        "declared=#{replacement.declared_type.inspect} " \
          "intake_detected=#{replacement.intake_detected.inspect} " \
          "report_recheck=#{replacement.recheck_type.inspect}",
      )
      @ledger.check(
        "act3.report_does_not_borrow_original_evidence",
        replacement.recheck_type != original.recheck_type &&
          replacement.recheck_sha256 == replacement.content_sha256 &&
          replacement.recheck_type == "text/plain",
        "replacement conclusion stays bound to its own bytes (#{replacement.recheck_type}); " \
          "original stays #{original.recheck_type}",
      )

      original.evidence_status = "verified"
      replacement.evidence_status = "declared_type_contradicts_detection"

      original.read("report.reconciliation.verdict", original.evidence_status,
                    "AuditReport#reconcile", @ledger)
      replacement.read("report.reconciliation.verdict", replacement.evidence_status,
                        "AuditReport#reconcile", @ledger)
    end

    def evaluate
      # Summary checks are registered by the acts; nothing else to do.
    end

    def intake_cached(tag:, act:, content:, filename:, declared:, intake_target:)
      @detector.target = intake_target
      io = DeclaredUploadIO.new(content, filename: filename, content_type: declared)
      attacher = @audit_shrine::Attacher.new(cache: :cache, store: :store)
      attacher.attach(io, storage: :cache)
      file = attacher.file

      disk_path = @audit_shrine.storages[:cache].path(file.id).to_s
      sha256 = Digest::SHA256.file(disk_path).hexdigest

      binding = VersionBinding.new(
        tag: tag,
        act: act,
        version_tag: "#{tag.downcase}-#{file.id[0, 8]}",
        display_name: filename,
        storage_key: file.storage_key.to_s,
        file_id: file.id,
        disk_path: disk_path,
        content_sha256: sha256,
        byte_size: content.bytesize,
        declared_type: declared,
        intake_detected: file.mime_type,
        saved_mime_type: file.metadata["mime_type"],
        record_json: file.data.to_json,
      )
      @bindings[tag] = binding

      binding.read("metadata.mime_type_at_intake", file.mime_type,
                    "Shrine#upload extract_metadata", @ledger)
      @ledger.record_version_bind(
        binding: tag,
        version: binding.version_tag,
        display_name: filename,
        id: file.id,
        sha256: sha256,
        action: "intake",
      )
      binding
    end

    def restore_old_record(binding, restore_target:)
      @detector.target = restore_target
      @ledger.record_version_bind(
        binding: binding.tag,
        version: binding.version_tag,
        display_name: binding.display_name,
        id: binding.file_id,
        sha256: binding.content_sha256,
        action: "restore_old_metadata",
      )

      open_seq_before = @ledger.storage_opens.max_by { |event| event[:seq] }&.dig(:seq) || 0
      call_seq_before = @ledger.detector_calls.max_by { |call| call[:seq] }&.dig(:seq) || 0

      attacher = @audit_shrine::Attacher.new(cache: :cache, store: :store)
      attacher.assign(binding.record_json)
      restored = attacher.file

      binding.restored_mime_type = restored.mime_type
      binding.restored_id = restored.id

      binding.restore_open_ids = @ledger.storage_opens
        .select { |event| event[:seq] > open_seq_before }
        .map { |event| event[:id] }
      binding.restore_detector_seqs = @ledger.detector_calls
        .select { |call| call[:seq] > call_seq_before }
        .map { |call| call[:seq] }

      binding.read("metadata.mime_type_after_restore", restored.mime_type,
                   "restore_cached_data -> refresh_metadata!", @ledger)
      binding
    end

    def recheck(binding, recheck_target:)
      @detector.target = recheck_target
      uploaded = @audit_shrine.uploaded_file(JSON.parse(binding.record_json))
      begin
        result = @audit_shrine.determine_mime_type(uploaded)
        call = @ledger.detector_calls.last
        binding.recheck_type = result
        binding.recheck_sha256 = call[:sha256]
        binding.recheck_call_seq = call[:seq]
        binding.read("report.independent_recheck.mime_type", result,
                     "AuditReport re-probe via determine_mime_type", @ledger)
      ensure
        uploaded.close if uploaded.respond_to?(:close)
      end
      binding
    end
  end

  # Human-readable plain-text rendering of the audit result.
  module TextReport
    module_function

    def render(scenario)
      hash = scenario.report_hash
      ledger = hash[:ledger]
      out = []

      out << "=" * 78
      out << "媒体类型证据审计：旧记录恢复 · 探测器打开当前文件 · 同名替换对账"
      out << "问题编号 FB-20261207-WORK-58603 / Shrine #{Shrine.version}"
      out << "本地证据库（真实 FileSystem 缓存）: #{hash[:vault_root]}"
      out << "=" * 78

      out << ""
      out << "[1] 之前保存的媒体类型出现在接入的哪一步"
      out << "-" * 78
      trace = [
        "Shrine#upload(io)                         lib/shrine.rb:208",
        "  └─ metadata = get_metadata(io)          lib/shrine.rb:211,288",
        "     └─ extract_metadata -> mime_type      lib/shrine.rb:232-238",
        "        ├─ 无 determine_mime_type：采信 Content-Type 并告警",
        "        │                                  lib/shrine.rb:265-270",
        "        └─ determine_mime_type 插件：分析器实际读取字节",
        "                                           lib/shrine/plugins/determine_mime_type.rb:70-72,25-39",
        "           内置 :file：IO.copy_stream 给 `file --mime-type -`",
        "                                           lib/shrine/plugins/determine_mime_type.rb:94-121",
        "  └─ UploadedFile#data 序列化 metadata    lib/shrine/uploaded_file.rb:222-224",
        "  审阅读取：UploadedFile#mime_type         lib/shrine/uploaded_file.rb:67-69",
        "",
        "恢复旧记录：",
        "Attacher#assign -> attach_cached          lib/shrine/attacher.rb:70-101",
        "  └─ restore_cached_data 的 cached 钩子   lib/shrine/plugins/restore_cached_data.rb:14-25",
        "     └─ UploadedFile#refresh_metadata!    lib/shrine/plugins/refresh_metadata.rb:15-21",
        "        重新 open 当前缓存文件并再次检测，刷新值合并进 metadata",
      ]
      out.concat(trace)

      out << ""
      out << "[2] 自述通道对照（不检测也能把 image/png 写进保存字段）"
      out << "-" * 78
      ledger[:checks].select { |c| c[:name].start_with?("act0") }.each do |check|
        out << format_check(check)
      end
      ledger[:logger_lines].each do |line|
        out << "  日志: #{line.strip}" if line.include?("MIME") || line.include?("Content-Type")
      end

      out << ""
      out << "[3] 两份展示类型相同的本地缓存附件（恢复时绑定版本 + 探测观测）"
      out << "-" * 78
      hash[:bindings].select { |b| b[:act] == 2 }.each do |binding|
        out << render_binding(binding, ledger)
      end

      out << ""
      out << "  探测器调用序列（seq / target / 读取字节 / sha12 / 脚本返回 / 真实魔数）:"
      ledger[:detector_calls].each do |call|
        out << format_detector_call(call)
      end

      out << ""
      out << "[4] 已验证原附件 vs 同名替换件对账（report.png）"
      out << "-" * 78
      hash[:bindings].select { |b| b[:act] == 3 }.each do |binding|
        out << render_binding(binding, ledger)
      end

      nil_call = ledger[:detector_calls].find { |c| c[:target] == "c-repl-restore" }
      out << ""
      out << "  替换件检测替身的无结果调用:"
      out << "    seq=#{nil_call[:seq]} target=#{nil_call[:target]} " \
             "scripted=#{nil_call[:scripted]} stub_returned=#{nil_call[:returned].inspect} " \
             "bytes=#{nil_call[:byte_size]} magic_from_same_bytes=#{nil_call[:magic_type].inspect}"

      out << ""
      out << "  值读取序列（报告/审阅人最后读到的值）:"
      ledger[:value_reads].each do |read|
        out << "    seq=#{read[:seq].to_s.rjust(2)} [#{read[:binding]}] " \
               "#{read[:field]} = #{read[:value].inspect}  <= #{read[:source]}"
      end

      out << ""
      out << "[5] 审计断言"
      out << "-" * 78
      ledger[:checks].each { |check| out << format_check(check) }

      passed = ledger[:checks].count { |c| c[:passed] }
      total = ledger[:checks].size
      out << ""
      out << "=" * 78
      out << if ledger[:ok]
               "结论: AUDIT OK — #{passed}/#{total} 项检查通过；原证据可复查，自述类型与检测结论已按版本区分。"
             else
               "结论: AUDIT FAILED — #{passed}/#{total} 项通过，失败项："
             end
      ledger[:checks].reject { |check| check[:passed] }.each do |check|
        out << "  ✗ #{check[:name]}: #{check[:detail]}"
      end
      out << "=" * 78

      out.join("\n")
    end

    def format_check(check)
      marker = check[:passed] ? "✓" : "✗"
      line = "#{marker} #{check[:name]}"
      line += " — #{check[:detail]}" if check[:detail] && !check[:detail].to_s.empty?
      line
    end

    def render_binding(binding, _ledger)
      lines = [
        "  ● #{binding[:tag]}  版本=#{binding[:version]}  显示名=#{binding[:display_name]}",
        "    storage=#{binding[:storage]} id=#{binding[:id]}",
        "    本地路径=#{binding[:disk_path]}",
        "    sha256=#{binding[:sha256]} bytes=#{binding[:byte_size]}",
        "    自述类型 declared=#{binding[:declared_type].inspect}",
        "    接入检测 intake_detected=#{binding[:intake_detected_type].inspect} " \
          "保存值 saved_mime=#{binding[:saved_mime_type].inspect}",
      ]
      if binding[:restored_mime_type] || binding[:restored_id]
        lines << "    恢复后 restored_mime=#{binding[:restored_mime_type].inspect} " \
                 "restore_open_ids=#{binding[:restore_open_ids].inspect} " \
                 "detector_seqs=#{binding[:restore_detector_seqs].inspect}"
      end
      if binding[:report_recheck_type]
        lines << "    报告独立复查 recheck=#{binding[:report_recheck_type].inspect} " \
                 "recheck_sha=#{binding[:report_recheck_sha256][0, 12]} seq=#{binding[:report_recheck_call_seq]}"
      end
      lines << "    对账结论 status=#{binding[:evidence_status].inspect}" if binding[:evidence_status]
      lines
    end

    def format_detector_call(call)
      "    seq=#{call[:seq].to_s.rjust(2)} [#{call[:target].ljust(18)}] " \
        "io=#{call[:io_class].split("::").last.ljust(18)} bytes=#{call[:byte_size].to_s.rjust(3)} " \
        "sha=#{(call[:sha256] || "-")[0, 12]} returned=#{call[:returned].inspect.ljust(16)} " \
        "magic=#{call[:magic_type].inspect} completed=#{call[:completed]}"
    end
  end

  def self.run_cli(argv)
    root = ENV["MEDIA_TYPE_EVIDENCE_VAULT"]
    json_path = nil
    argv.each_with_index do |arg, index|
      case arg
      when "--root" then root = argv[index + 1]
      when "--json" then json_path = argv[index + 1]
      end
    end
    root ||= File.join(Dir.tmpdir, "media-type-evidence-audit-#{Process.pid}")

    scenario = Scenario.new(vault_root: root).run
    puts TextReport.render(scenario)

    if json_path
      FileUtils.mkdir_p(File.dirname(json_path))
      File.write(json_path, JSON.pretty_generate(scenario.report_hash))
      puts "\nJSON report written to #{json_path}"
    end

    scenario.ledger.ok? ? 0 : 1
  end
end

if __FILE__ == $PROGRAM_NAME
  exit MediaTypeEvidenceAudit.run_cli(ARGV)
end
