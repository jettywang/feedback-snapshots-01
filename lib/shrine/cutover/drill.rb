# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "stringio"
require "time"

class Shrine
  module Cutover
    # Offline cutover drill.
    #
    # It builds two coexisting stores with the same key but different bytes,
    # then exercises every routing decision with the real Shrine contracts:
    #
    #   1. a historical record whose serialized storage key (`store`) now
    #      points at the new implementation is read through an explicitly
    #      approved mapping and gets the legacy bytes;
    #   2. a fresh attachment is uploaded through the switched `:store`
    #      uploader and lands on the new official target;
    #   3. Shrine's `fallback_storage` existence ordering is run as a negative
    #      control and is shown to serve the same-key new candidate;
    #   4. the switch is persisted as `paused`, after which the old version and
    #      the just-saved version are each re-read once and checked.
    #
    # Every storage action is appended to `actions.jsonl` via RecordLog, and a
    # Markdown/JSON report is written next to the trace.
    class Drill
      class CheckFailed < StandardError
      end

      SHARED_KEY = "reports/normal-attachment.txt"
      NEW_WRITE_KEY = "reports/post-cutover-note.txt"

      OLD_RECORD_REF = "feedback_attachments:att-1001"
      NEW_RECORD_REF = "feedback_attachments:att-2002"

      APPROVED_MAPPING_ID = "map-old-record-approved"
      PENDING_MAPPING_ID = "map-same-key-new-candidate-pending"
      WRITE_RECEIPT_ID = "map-new-write-receipt"

      OLD_CONTENT = <<~CONTENT
        [legacy-fs-v1] historical attachment bytes
        key=reports/normal-attachment.txt
        reader=original-shrine-filesystem-approved-mapping
        record=feedback_attachments:att-1001
        这是旧存储中保留的历史正常附件，只能凭明确获准映射读取。
      CONTENT

      NEW_DUPLICATE_CONTENT = <<~CONTENT
        [cutover-fs-v2] same-key duplicate candidate
        key=reports/normal-attachment.txt
        storage=new-cutover-implementation
        note=same key as the legacy attachment but different content
        这是新存储中与旧附件键名相同、内容不同的正常附件（迁移盘点候选）。
      CONTENT

      NEW_WRITE_CONTENT = <<~CONTENT
        [cutover-fs-v2] freshly written attachment
        key=reports/post-cutover-note.txt
        write-target=official-switch-store
        record=feedback_attachments:att-2002
        这是切换后经正式 :store 目标新写入并保存的附件。
      CONTENT

      STEPS = [
        { "step" => 1, "title" => "准备离线环境", "detail" => "使用 .feedback/bundle-env 的 vendor gems，无需网络或外部服务。" },
        { "step" => 2, "title" => "放置同键异内容 fixtures", "detail" => "旧 FileSystem 与新 CutoverFileSystem 各写一个键为 #{SHARED_KEY}、摘要不同的正常附件。" },
        { "step" => 3, "title" => "旧记录走明确获准映射", "detail" => "历史 Shrine 数据仍是 storage=store + #{SHARED_KEY}；approved_mapping 插件把 open/url 重定向到 :legacy 并校验摘要。" },
        { "step" => 4, "title" => "新写附件走正式切换目标", "detail" => "通过 #{":store"} 上传器写入 #{NEW_WRITE_KEY}，落点为新 CutoverFileSystem，生成写入回执。" },
        { "step" => 5, "title" => "运行存在性回退反例", "detail" => "用 fallback_storage 对同一历史数据读取，证明按同名候选/存在性会取到新字节。" },
        { "step" => 6, "title" => "暂停切换并持久化状态", "detail" => "CutoverSwitch 写入 switch-state.json mode=paused；读取路由不依赖切换开关。" },
        { "step" => 7, "title" => "暂停后各重读一次", "detail" => "分别重读旧版本（获准映射→旧字节）与刚保存版本（持久化数据→新目标），核对落点、内容与待确认映射。" },
      ].freeze

      def self.run!(workdir: nil)
        report = new(workdir || default_workdir).run
        return report if report["all_checks_passed"]

        failed = report["checks"].reject { |check| check["passed"] }
        raise CheckFailed,
              "drill checks failed: #{failed.map { |check| check["id"] }.join(", ")}"
      end

      def self.default_workdir
        File.expand_path("../../../tmp/storage-cutover-drill", __dir__)
      end

      attr_reader :workdir

      def initialize(workdir)
        @workdir = Pathname(workdir)
        @checks = []
      end

      def run
        prepare_workdir!
        @log = RecordLog.new(@workdir.join("actions.jsonl"))
        @started_at = Time.now.utc.iso8601(3)
        @old_sha = sha256(OLD_CONTENT)
        @new_duplicate_sha = sha256(NEW_DUPLICATE_CONTENT)
        @new_write_sha = sha256(NEW_WRITE_CONTENT)

        begin
          setup_topology!
          seed_fixtures!
          register_mappings!
          active_cutover_phase!
          negative_control_phase!
          paused_reread_phase!
        rescue StandardError => error
          @fatal_error = { "class" => error.class.name, "message" => error.message }
          @log.record("drill.error", error: @fatal_error, backtrace: error.backtrace.first(8))
        end

        report = build_report
        write_artifacts!(report)
        report
      end

      private

      def prepare_workdir!
        FileUtils.rm_rf(@workdir)
        @workdir.mkpath
      end

      def setup_topology!
        @log.record("drill.phase", phase: "setup", step: 0, title: "装配新旧两套存储与路由")

        old_root = @workdir.join("old-store")
        new_root = @workdir.join("new-store")

        old_filesystem = Shrine::Storage::FileSystem.new(old_root, prefix: "legacy")
        new_filesystem = Shrine::Storage::CutoverFileSystem.new(new_root, url_prefix: "cutover-v2")

        @old_storage = RecordingStorage.new(old_filesystem, "legacy", log: @log)
        @new_storage = RecordingStorage.new(new_filesystem, "new", log: @log)
        @old_root = old_root.to_s
        @new_root = new_root.to_s

        @mapped_shrine = Class.new(Shrine)
        @mapped_shrine.storages[:legacy] = @old_storage
        @mapped_shrine.storages[:store] = @new_storage
        @ledger = MappingLedger.new([], path: @workdir.join("mapping-ledger.json"))
        @mapped_shrine.plugin(:approved_mapping, ledger: @ledger)

        @hazard_shrine = Class.new(Shrine)
        @hazard_shrine.storages[:legacy] = @old_storage
        @hazard_shrine.storages[:store] = @new_storage
        @hazard_shrine.plugin(:fallback_storage, store: :legacy)

        @switch = CutoverSwitch.new(
          path: @workdir.join("switch-state.json"),
          mode: CutoverSwitch::ACTIVE,
          reason: "演练开始：正式切换目标 :store 绑定新一代 CutoverFileSystem",
        )

        @log.record(
          "drill.topology",
          old: { shrine_key: "legacy", role: "historical-approved-reader",
                 implementation: old_filesystem.class.name, root: old_filesystem.directory.to_s,
                 url_prefix: "/legacy" },
          new: { shrine_key: "store", role: "official-cutover-target",
                 implementation: new_filesystem.implementation, root: new_filesystem.directory.to_s,
                 layout: "blobs/<key>", url_prefix: "/cutover-v2" },
          switch: @switch.to_h,
        )
      end

      def seed_fixtures!
        @log.record("drill.phase", phase: "seed", step: 2,
                    title: STEPS[1]["title"])

        @old_storage.upload(StringIO.new(OLD_CONTENT), SHARED_KEY)
        @new_storage.upload(StringIO.new(NEW_DUPLICATE_CONTENT), SHARED_KEY)

        old_disk_sha = Digest::SHA256.file(@old_storage.path(SHARED_KEY)).hexdigest
        new_disk_sha = Digest::SHA256.file(@new_storage.path(SHARED_KEY)).hexdigest

        check!("seed-old-fixture",
               "旧存储存在键 #{SHARED_KEY} 且为旧字节摘要",
               old_disk_sha == @old_sha,
               expected: @old_sha, actual: old_disk_sha)
        check!("seed-new-duplicate-fixture",
               "新存储存在同名键 #{SHARED_KEY} 且为不同内容摘要",
               new_disk_sha == @new_duplicate_sha && new_disk_sha != @old_sha,
               expected: "new=#{@new_duplicate_sha} distinct from old=#{@old_sha}",
               actual: new_disk_sha)
      end

      def register_mappings!
        @log.record("drill.phase", phase: "mapping-ledger", step: 2,
                    title: "写入离线获准映射台账（含一条待确认候选）")

        @ledger.add(
          id: APPROVED_MAPPING_ID,
          record_ref: OLD_RECORD_REF,
          source_storage: "store",
          key: SHARED_KEY,
          target_storage: "legacy",
          sha256: @old_sha,
          size: OLD_CONTENT.bytesize,
          status: MappingLedger::APPROVED,
          approved_by: "storage-governance@example.test",
          approved_at: "2026-12-08T09:00:00Z",
          note: "历史记录 att-1001 的原批准读法：旧 Shrine::Storage::FileSystem（legacy）。读取只认此显式映射并校验摘要。",
        )

        @ledger.add(
          id: PENDING_MAPPING_ID,
          record_ref: OLD_RECORD_REF,
          source_storage: "store",
          key: SHARED_KEY,
          target_storage: "store",
          sha256: @new_duplicate_sha,
          size: NEW_DUPLICATE_CONTENT.bytesize,
          status: MappingLedger::PENDING,
          proposed_by: "offline-migration-inventory",
          observed_at: @started_at,
          note: "离线盘点在新存储发现同名键候选；其摘要与已批准旧字节不同。同名候选不能证明可回退，待存储负责人确认，确认前不得用于旧记录读取。",
        )

        @ledger.save!

        check!("ledger-approved-row",
               "台账包含一条 approved 映射指向 legacy",
               @ledger.approved_for_coordinates(storage_key: "store", key: SHARED_KEY)&.id == APPROVED_MAPPING_ID,
               expected: APPROVED_MAPPING_ID,
               actual: @ledger.approved_for_coordinates(storage_key: "store", key: SHARED_KEY)&.id)
        check!("ledger-pending-row",
               "台账包含一条 pending_confirmation 同名候选",
               @ledger.pending.map(&:id) == [PENDING_MAPPING_ID],
               expected: [PENDING_MAPPING_ID].join(","),
               actual: @ledger.pending.map(&:id).join(","))
      end

      def active_cutover_phase!
        @log.record("drill.phase", phase: "active-cutover", step: 3,
                    title: STEPS[2]["title"], switch_mode: @switch.mode)

        @historical_data = {
          "id" => SHARED_KEY,
          "storage" => "store",
          "metadata" => {
            "filename" => "normal-attachment.txt",
            "mime_type" => "text/plain",
            "size" => OLD_CONTENT.bytesize,
          },
        }

        old_record = @mapped_shrine.uploaded_file(@historical_data)
        old_url = old_record.url
        old_bytes = old_record.open { |io| io.read }
        old_read_sha = sha256(old_bytes)
        mapping = @ledger.approved_for_coordinates(storage_key: "store", key: SHARED_KEY)
        old_landing = @old_storage.path(SHARED_KEY).to_s

        check!("active-old-url-routes-to-legacy",
               "旧记录 url 经获准映射生成 legacy URL",
               old_url == "/legacy/#{SHARED_KEY}",
               expected: "/legacy/#{SHARED_KEY}", actual: old_url)
        check!("active-old-open-returns-approved-bytes",
               "旧记录 open 读到的是旧字节且摘要等于批准值",
               same_bytes?(old_bytes, OLD_CONTENT) && old_read_sha == @old_sha && old_read_sha == mapping.sha256,
               expected: @old_sha, actual: old_read_sha)
        check!("active-old-open-lands-on-old-store",
               "旧记录 open 的实际落点在 old-store 目录内",
               old_landing.start_with?(@old_root) && File.file?(old_landing),
               expected: "#{@old_root}/...", actual: old_landing)

        @log.record(
          "drill.read",
          iteration: "active-old-version",
          actor: OLD_RECORD_REF,
          route: "approved_mapping:#{APPROVED_MAPPING_ID}",
          mapping_id: mapping.id,
          mapping_status: mapping.status,
          shrine_storage_key: "store",
          served_storage: "legacy",
          key: SHARED_KEY,
          url: old_url,
          landing_path: old_landing,
          sha256: old_read_sha,
          bytes: old_bytes.bytesize,
          content_first_line: old_bytes.lines.first&.strip,
          content_matches_approval: old_read_sha == mapping.sha256,
        )

        @log.record("drill.phase", phase: "active-write", step: 4,
                    title: STEPS[3]["title"])

        uploader = @mapped_shrine.new(:store)
        @saved_file = uploader.upload(
          StringIO.new(NEW_WRITE_CONTENT),
          location: NEW_WRITE_KEY,
          metadata: { "filename" => "post-cutover-note.txt", "mime_type" => "text/plain" },
        )

        saved_url = @saved_file.url
        saved_landing = @new_storage.path(NEW_WRITE_KEY).to_s
        saved_audit = @new_storage.target.audit_for(NEW_WRITE_KEY)

        check!("active-write-storage-key-is-official-target",
               "新写附件的 Shrine storage_key 为正式切换键 :store",
               @saved_file.storage_key == :store,
               expected: "store", actual: @saved_file.storage_key.to_s)
        check!("active-write-lands-on-new-implementation",
               "新写附件落点在 new-store 的 CutoverFileSystem 布局内",
               saved_landing.start_with?(@new_root) &&
                 saved_landing.include?("/blobs/") &&
                 File.file?(saved_landing),
               expected: "#{@new_root}/blobs/#{NEW_WRITE_KEY}", actual: saved_landing)
        check!("active-write-url-uses-new-prefix",
               "新写附件 url 使用新一代 URL 前缀",
               saved_url == "/cutover-v2/#{NEW_WRITE_KEY}",
               expected: "/cutover-v2/#{NEW_WRITE_KEY}", actual: saved_url)
        check!("active-write-integrity-audit",
               "新写附件审计摘要与写入内容一致",
               saved_audit && saved_audit["sha256"] == @new_write_sha &&
                 saved_audit["size"] == NEW_WRITE_CONTENT.bytesize,
               expected: @new_write_sha, actual: saved_audit&.dig("sha256"))

        @write_receipt = {
          "record_ref" => NEW_RECORD_REF,
          "shrine_data" => @saved_file.data,
          "url" => saved_url,
          "landing_path" => saved_landing,
          "sha256" => @new_write_sha,
          "bytes" => NEW_WRITE_CONTENT.bytesize,
          "audit" => saved_audit,
        }

        @ledger.add(
          id: WRITE_RECEIPT_ID,
          record_ref: NEW_RECORD_REF,
          source_storage: "store",
          key: NEW_WRITE_KEY,
          target_storage: "store",
          sha256: @new_write_sha,
          size: NEW_WRITE_CONTENT.bytesize,
          status: MappingLedger::WRITE_CONFIRMED,
          approved_by: "shrine-uploader:store=CutoverFileSystem",
          observed_at: @started_at,
          note: "切换后新写附件的写入回执：存储键 :store 即正式目标，映射由真实 upload 记录确认。",
        )
        @ledger.save!

        @log.record("drill.write_receipt", **@write_receipt)
      end

      def negative_control_phase!
        @log.record("drill.phase", phase: "negative-control", step: 5,
                    title: STEPS[4]["title"],
                    mechanism: "Shrine::Plugins::FallbackStorage (existence ordering)")

        hazard_record = @hazard_shrine.uploaded_file(@historical_data)
        hazard_url = hazard_record.url
        hazard_bytes = hazard_record.open { |io| io.read }
        hazard_sha = sha256(hazard_bytes)
        misrouted_to_duplicate = hazard_sha == @new_duplicate_sha && hazard_sha != @old_sha

        check!("negative-control-existence-picks-same-key-new-candidate",
               "反例：fallback_storage 按存在性把同名新候选给了旧记录（复现风险）",
               misrouted_to_duplicate && hazard_url == "/cutover-v2/#{SHARED_KEY}",
               expected: "served new duplicate #{@new_duplicate_sha}",
               actual: "served #{hazard_sha} via #{hazard_url}")

        @log.record(
          "drill.negative_control",
          actor: OLD_RECORD_REF,
          mechanism: "fallback_storage, store: :legacy (primary :store checked first by existence)",
          historical_coordinates: @historical_data["storage"] + "/" + SHARED_KEY,
          url: hazard_url,
          served_storage: "new",
          served_key: SHARED_KEY,
          served_sha256: hazard_sha,
          approved_old_sha256: @old_sha,
          misrouted: misrouted_to_duplicate,
          conclusion: "两处同名键内容不同；按存在性/优先级取到的是新字节。找到一个同名候选不能证明可以回退，旧读取必须依据 approved 映射。",
        )
      end

      def paused_reread_phase!
        @log.record("drill.phase", phase: "pause-switch", step: 6,
                    title: STEPS[5]["title"])

        @switch.pause!(reason: "演练步骤：暂停正式切换；此后只做重读核验，不再产生新写入")
        reloaded_switch = CutoverSwitch.load(@workdir.join("switch-state.json"))

        check!("switch-state-persisted-paused",
               "暂停状态已离线持久化且可重新加载",
               reloaded_switch.paused? && @switch.paused?,
               expected: CutoverSwitch::PAUSED, actual: reloaded_switch.mode)

        @log.record("drill.phase", phase: "paused-reread", step: 7,
                    title: STEPS[6]["title"], switch_mode: @switch.mode)

        old_reread = @mapped_shrine.uploaded_file(@historical_data)
        paused_old_url = old_reread.url
        paused_old_bytes = old_reread.open { |io| io.read }
        paused_old_sha = sha256(paused_old_bytes)
        paused_old_landing = @old_storage.path(SHARED_KEY).to_s

        check!("paused-reread-old-content",
               "暂停后重读旧版本：内容仍为获准旧字节",
               same_bytes?(paused_old_bytes, OLD_CONTENT) && paused_old_sha == @old_sha,
               expected: @old_sha, actual: paused_old_sha)
        check!("paused-reread-old-landing",
               "暂停后重读旧版本：落点仍是 old-store 的 legacy 路径",
               paused_old_landing.start_with?(@old_root) &&
                 paused_old_url == "/legacy/#{SHARED_KEY}",
               expected: "#{@old_root}/legacy/...", actual: paused_old_landing)
        @log.record(
          "drill.reread",
          iteration: "old-version",
          actor: OLD_RECORD_REF,
          switch_mode: @switch.mode,
          route: "approved_mapping:#{APPROVED_MAPPING_ID}",
          served_storage: "legacy",
          url: paused_old_url,
          landing_path: paused_old_landing,
          sha256: paused_old_sha,
          content_matches_approval: paused_old_sha == @old_sha,
        )

        saved_reread = @mapped_shrine.uploaded_file(@saved_file.data)
        paused_saved_url = saved_reread.url
        paused_saved_bytes = saved_reread.open { |io| io.read }
        paused_saved_sha = sha256(paused_saved_bytes)
        paused_saved_landing = @new_storage.path(NEW_WRITE_KEY).to_s

        check!("paused-reread-saved-content",
               "暂停后重读刚保存版本：内容与写入一致",
               same_bytes?(paused_saved_bytes, NEW_WRITE_CONTENT) && paused_saved_sha == @new_write_sha,
               expected: @new_write_sha, actual: paused_saved_sha)
        check!("paused-reread-saved-landing",
               "暂停后重读刚保存版本：落点仍是 new-store 正式目标",
               saved_reread.storage_key == :store &&
                 paused_saved_landing.start_with?(@new_root) &&
                 paused_saved_url == "/cutover-v2/#{NEW_WRITE_KEY}",
               expected: "#{@new_root}/blobs/#{NEW_WRITE_KEY}", actual: paused_saved_landing)
        @log.record(
          "drill.reread",
          iteration: "just-saved-version",
          actor: NEW_RECORD_REF,
          switch_mode: @switch.mode,
          route: "persisted-shrine-data(storage=store)",
          shrine_storage_key: saved_reread.storage_key.to_s,
          served_storage: "new",
          url: paused_saved_url,
          landing_path: paused_saved_landing,
          sha256: paused_saved_sha,
          content_matches_write_receipt: paused_saved_sha == @new_write_sha,
        )

        pending = @ledger.pending
        authoritative = @ledger.approved_for_coordinates(storage_key: "store", key: SHARED_KEY)

        check!("pending-mapping-still-awaiting-confirmation",
               "仍有且仅有一条映射待确认（新存储同名候选），且它不参与旧读取",
               pending.size == 1 &&
                 pending.first.id == PENDING_MAPPING_ID &&
                 pending.first.sha256 == @new_duplicate_sha &&
                 authoritative&.id == APPROVED_MAPPING_ID,
               expected: "#{PENDING_MAPPING_ID} pending; authoritative=#{APPROVED_MAPPING_ID}",
               actual: "pending=#{pending.map(&:id).join(",")}; authoritative=#{authoritative&.id}")
      end

      def build_report
        checks = @checks
        all_passed = checks.all? { |check| check["passed"] } && @fatal_error.nil?

        report = {
          "question_id" => "FB-20261208-WORK-58607",
          "title" => "双存储切换：真实读取落点离线演练",
          "started_at" => @started_at,
          "generated_at" => Time.now.utc.iso8601(3),
          "workdir" => @workdir.to_s,
          "result" => all_passed ? "PASS" : "FAIL",
          "all_checks_passed" => all_passed,
          "fatal_error" => @fatal_error,
          "switch" => @switch ? @switch.to_h : nil,
          "constants" => {
            "shared_key" => SHARED_KEY,
            "new_write_key" => NEW_WRITE_KEY,
            "old_sha256" => @old_sha,
            "new_duplicate_sha256" => @new_duplicate_sha,
            "new_write_sha256" => @new_write_sha,
          },
          "steps" => STEPS,
          "topology" => @log.records.find { |entry| entry["kind"] == "drill.topology" },
          "checks" => checks,
          "mapping_entries" => @ledger ? @ledger.entries.map(&:to_h) : [],
          "pending_mappings" => @ledger ? @ledger.pending.map(&:to_h) : [],
          "write_receipt" => @write_receipt,
          "actions" => @log.records,
          "artifacts" => {
            "actions_jsonl" => @workdir.join("actions.jsonl").to_s,
            "mapping_ledger_json" => @workdir.join("mapping-ledger.json").to_s,
            "switch_state_json" => @workdir.join("switch-state.json").to_s,
            "report_json" => @workdir.join("drill-report.json").to_s,
            "report_markdown" => @workdir.join("drill-report.md").to_s,
          },
        }
        report["markdown"] = render_markdown(report)
        report
      end

      def write_artifacts!(report)
        @workdir.join("drill-report.json").write(JSON.pretty_generate(report.except("markdown")) + "\n")
        @workdir.join("drill-report.md").write(report["markdown"])
      end

      def sha256(content)
        Digest::SHA256.hexdigest(content)
      end

      def same_bytes?(actual, expected)
        actual.to_s.b == expected.to_s.b
      end

      def check!(id, name, passed, expected:, actual:)
        entry = {
          "id" => id,
          "name" => name,
          "passed" => !!passed,
          "expected" => expected,
          "actual" => actual.to_s,
        }
        @checks << entry
        if @log
          @log.record("drill.check", id: id, name: name, passed: !!passed,
                                     expected: expected, actual: actual.to_s)
        end

        return entry if passed

        raise CheckFailed, "#{id} failed: expected #{expected.inspect}, actual #{actual.inspect}"
      end

      def render_markdown(report)
        lines = []
        lines << "# 双存储切换离线演练记录"
        lines << ""
        lines << "- 任务：FB-20261208-WORK-58607（附件存储换实现，核验每个动作的真实落点）"
        lines << "- 生成时间（UTC）：#{report["generated_at"]}"
        lines << "- 工作目录：`#{report["workdir"]}`"
        lines << "- 结束时切换状态：`#{report["switch"]&.fetch("mode", nil)}`（paused=已暂停切换）"
        lines << "- 总体结果：**#{report["result"]}**（#{report["checks"].count { |c| c["passed"] }}/#{report["checks"].size} 项检查通过）"
        lines << ""
        lines << "## 短演练步骤"
        lines << ""
        report["steps"].each do |step|
          lines << "#{step["step"]}. #{step["title"]} — #{step["detail"]}"
        end
        lines << ""
        lines << "复现命令（离线，使用仓库自带 vendor）："
        lines << ""
        lines << "```sh"
        lines << ".feedback/bundle-env exec ruby -Ilib bin/storage_cutover_drill"
        lines << "```"
        lines << ""

        topology = report["topology"] || {}
        lines << "## 拓扑：新旧两套存储"
        lines << ""
        lines << md_table(
          ["角色", "Shrine 键", "实现", "物理根/布局", "URL 前缀"],
          [
            ["旧（历史已批准读法）", "`legacy`", topology.dig("old", "implementation"),
             "`#{topology.dig("old", "root")}`", "`/legacy`"],
            ["新（正式切换目标）", "`store`", topology.dig("new", "implementation"),
             "`#{topology.dig("new", "root")}`（布局 `blobs/<key>`）", "`/cutover-v2`"],
          ],
        )
        lines << ""
        constants = report["constants"]
        lines << "同键异内容 fixtures：键 `#{constants["shared_key"]}`"
        lines << ""
        lines << md_table(
          ["版本", "SHA-256", "内容首行"],
          [
            ["旧存储旧字节（批准）", constants["old_sha256"], "`[legacy-fs-v1] historical attachment bytes`"],
            ["新存储同名候选（待确认）", constants["new_duplicate_sha256"], "`[cutover-fs-v2] same-key duplicate candidate`"],
            ["切换后新写入", constants["new_write_sha256"], "`[cutover-fs-v2] freshly written attachment`"],
          ],
        )
        lines << ""

        uploads = report["actions"].select { |entry| entry["kind"] == "storage.upload" }
        lines << "## 写入记录（storage.upload）"
        lines << ""
        lines << md_table(
          ["seq", "存储", "键", "实际落点路径", "SHA-256", "字节"],
          uploads.map do |entry|
            [entry["seq"], entry["storage"], "`#{entry["key"]}`", "`#{entry["landing_path"]}`",
             entry["sha256"], entry["size"]]
          end,
        )
        lines << ""

        urls = report["actions"].select { |entry| entry["kind"] == "storage.url" }
        lines << "## URL 记录（storage.url）"
        lines << ""
        lines << md_table(
          ["seq", "存储", "键", "生成的 URL"],
          urls.map { |entry| [entry["seq"], entry["storage"], "`#{entry["key"]}`", "`#{entry["url"]}`"] },
        )
        lines << ""

        opens = report["actions"].select { |entry| entry["kind"] == "storage.open" }
        lines << "## open 记录（storage.open，实际打开路径）"
        lines << ""
        lines << md_table(
          ["seq", "存储", "键", "实际打开的文件路径"],
          opens.map { |entry| [entry["seq"], entry["storage"], "`#{entry["key"]}`", "`#{entry["landing_path"]}`"] },
        )
        lines << ""

        lines << "## 关键读取核对"
        lines << ""
        read_events = report["actions"].select do |entry|
          %w[drill.read drill.negative_control drill.reread drill.write_receipt].include?(entry["kind"])
        end
        lines << md_table(
          ["事件", "对象/阶段", "路由", "存储", "URL / 落点", "SHA-256", "结论"],
          read_events.map do |entry|
            label =
              case entry["kind"]
              when "drill.read" then "旧记录·活跃期读取"
              when "drill.negative_control" then "反例·fallback 存在性"
              when "drill.reread" then "暂停后重读·#{entry["iteration"]}"
              when "drill.write_receipt" then "新写回执"
              end
            route = entry["route"] || entry["mechanism"] || entry["shrine_data"]&.dig("storage") || ""
            location = entry["url"] ? "`#{entry["url"]}`" : "`#{entry["landing_path"]}`"
            served_storage = entry["served_storage"] || entry["storage"] ||
                             entry.dig("shrine_data", "storage")
            sha = entry["sha256"] || entry["served_sha256"]
            conclusion =
              if entry["kind"] == "drill.negative_control"
                entry["misrouted"] ? "取到新候选（风险复现）" : "未误路由"
              elsif entry.key?("content_matches_approval")
                entry["content_matches_approval"] ? "内容=批准旧字节" : "摘要不符"
              elsif entry.key?("content_matches_write_receipt")
                entry["content_matches_write_receipt"] ? "内容=写入版本" : "摘要不符"
              elsif entry["kind"] == "drill.write_receipt"
                "已落正式目标"
              else
                ""
              end
            [label, entry["actor"] || entry["record_ref"], route, served_storage,
             location, sha, conclusion]
          end,
        )
        lines << ""

        lines << "## 映射台账（#{report["mapping_entries"].size} 条）"
        lines << ""
        lines << md_table(
          ["映射 ID", "记录", "历史坐标", "目标", "状态", "SHA-256"],
          report["mapping_entries"].map do |entry|
            [entry["id"], entry["record_ref"],
             "#{entry["source_storage"]}/#{entry["key"]}", entry["target_storage"],
             entry["status"], entry["sha256"]]
          end,
        )
        lines << ""
        pending = report["pending_mappings"]
        if pending.empty?
          lines << "没有待确认映射。"
        else
          pending.each do |entry|
            lines << "- **仍待确认**：`#{entry["id"]}`（#{entry["record_ref"]} → 新存储同名键 `#{entry["key"]}`，候选摘要 `#{entry["sha256"]}`）。#{entry["note"]}"
          end
        end
        lines << ""

        lines << "## 检查项"
        lines << ""
        lines << md_table(
          ["ID", "检查", "结果", "期望", "实际"],
          report["checks"].map do |check|
            [check["id"], check["name"], check["passed"] ? "✅ PASS" : "❌ FAIL",
             check["expected"].to_s, check["actual"].to_s]
          end,
        )
        lines << ""
        lines << "## 产物"
        lines << ""
        report["artifacts"].each do |name, path|
          lines << "- `#{name}`: `#{path}`"
        end
        lines << ""
        lines << "原始逐条动作记录见 `actions.jsonl`（含每次 `exists?` 探测）。"
        lines << ""
        lines.join("\n")
      end

      def md_table(headers, rows)
        output = []
        output << "| #{headers.join(" | ")} |"
        output << "| #{headers.map { |_| "---" }.join(" | ")} |"
        rows.each do |row|
          escaped = row.map { |cell| cell.to_s.gsub("|", "\\|").gsub("\n", " ") }
          output << "| #{escaped.join(" | ")} |"
        end
        output.join("\n")
      end
    end
  end
end
