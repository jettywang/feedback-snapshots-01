# frozen_string_literal: true

# 附件物理清理 + 保全证据演练（FB-20261208-WORK-58606）
#
# 本文件只依赖 Ruby 标准库与仓库内的 Shrine 真实实现（-Ilib 或本文件自行把
# 仓库 lib 加入 $LOAD_PATH）。演练全程走 Shrine 的实际删除路径：
#   delete_raw  : Shrine::InstanceMethods#_upload 在上传结束后 File.unlink(io.path)
#   keep_files   : Shrine::Attacher#destroy? 被覆盖为 false，destroy_attached 不触达存储
#   file_system  : Shrine::Storage::FileSystem#delete(id) 解析绝对路径后 Pathname#delete，
#                 Errno::ENOENT 被吞掉，因此按原键重试是幂等 no-op。

repo_lib = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(repo_lib) unless $LOAD_PATH.include?(repo_lib)

require "json"
require "digest"
require "logger"
require "fileutils"
require "pathname"
require "stringio"
require "securerandom"

require "shrine"
require "shrine/storage/file_system"
Shrine.logger = Logger.new(File::NULL) # 演练输出不被 delete_raw 的弃用告警干扰
require "shrine/plugins/delete_raw"
require "shrine/plugins/keep_files"

module Drill
  WORK_ORDER_ID = "WO-20261208-FB58606"
  QUESTION_ID   = "FB-20261208-WORK-58606"
  TITLE         = "旧附件清理：保全期原件的记录移除与底层删除顺序演练"
  HOLD_ID       = "HOLD-20261208-58606"

  # 上传临时文件与保全中的已存附件共用的“显示名称”（Shrine metadata filename）。
  SAME_DISPLAY = "保全同名附件-WO58606.dat"
  NORMAL_DISPLAY = "普通可清理附件-WO58606.dat"

  ACTOR_AUTO   = "演练编排器（Shrine 实际路径）"
  ACTOR_ONCALL = "值班员·林岚"

  class DeleteAckPending < Shrine::Error; end
  class HoldProtected < Shrine::Error; end

  def self.now_utc
    t = Time.now.utc
    t.strftime("%Y-%m-%dT%H:%M:%S.") + format("%03d", (t.tv_usec / 1000)) + "Z"
  end

  def self.now_local
    Time.now.strftime("%Y-%m-%d %H:%M:%S %z")
  end

  def self.sha256_file(path)
    Digest::SHA256.file(path).hexdigest
  rescue Errno::ENOENT
    nil
  end

  def self.sha256_hex(content)
    Digest::SHA256.hexdigest(content)
  end

  # ---------------------------------------------------------------------------
  # 工单事件账本：append-only 事件流 + 机器可读 work-order.json / events.jsonl
  # ---------------------------------------------------------------------------
  class Ledger
    attr_reader :meta, :events
    attr_accessor :status

    def initialize(meta: nil)
      @meta = meta || {
        "work_order_id" => WORK_ORDER_ID,
        "question_id" => QUESTION_ID,
        "title" => TITLE,
        "schema" => "drill-work-order/1",
        "created_at" => Drill.now_utc,
        "ruby" => RUBY_VERSION,
        "shrine_version" => Shrine::VERSION::STRING,
        "shrine_lib" => File.expand_path("../../lib", __FILE__)
      }
      @events = []
      @seq = 0
      @status = "running"
    end

    def record(type, phase:, actor: ACTOR_AUTO, **fields)
      @seq += 1
      event = {
        "seq" => @seq,
        "at" => Drill.now_utc,
        "type" => type,
        "phase" => phase,
        "actor" => actor
      }
      fields.each do |key, value|
        event[key.to_s] = value
      end
      @events << event
      event
    end

    def load_from_file!(path)
      payload = JSON.parse(File.read(path))
      @meta = payload["work_order"] || @meta
      @events = payload["events"] || []
      @seq = @events.map { |e| e["seq"].to_i }.max || 0
      @status = payload["status"] || "running"
      self
    end

    def write_reports!(reports_dir)
      FileUtils.mkdir_p(reports_dir)
      payload = { "work_order" => @meta, "status" => @status, "events" => @events }
      File.write(File.join(reports_dir, "work-order.json"), JSON.pretty_generate(payload) + "\n")
      File.open(File.join(reports_dir, "events.jsonl"), "w") do |io|
        @events.each { |event| io.write(JSON.generate(event) + "\n") }
      end
      self
    end

    def self.load(path)
      new.load_from_file!(path)
    end

    def deletion_requests
      @events.select { |e| %w[raw_source_delete_request storage_delete_request].include?(e["type"]) }
    end
  end

  # ---------------------------------------------------------------------------
  # 在 File.unlink / File.delete 边界追踪“真正请求删除的路径”，并保留调用栈，
  # 用于把 delete_raw 的源清理与 FileSystem#delete 的底层删除归因到 Shrine 帧。
  # ---------------------------------------------------------------------------
  module DeletionTrace
    @records = []
    @installed = false
    @seq = 0

    module_function

    def records
      @records
    end

    def install!
      return if @installed

      @installed = true
      File.singleton_class.class_eval do
        alias_method :drill_orig_file_delete, :delete

        define_method(:delete) do |*paths|
          frames = caller_locations(1, 18).map(&:to_s)
          start_index = DeletionTrace.records.size
          paths.each do |path|
            DeletionTrace.records << {
              "trace_id" => SecureRandom.hex(8),
              "seq" => DeletionTrace.next_seq,
              "at" => Drill.now_utc,
              "path" => File.expand_path(path.to_s),
              "raised" => nil,
              "callers" => frames
            }
          end
          begin
            drill_orig_file_delete(*paths)
          rescue StandardError => e
            DeletionTrace.records[start_index...DeletionTrace.records.size].each do |record|
              record["raised"] = "#{e.class}: #{e.message}"
            end
            raise
          end
        end

        alias_method :unlink, :delete
      end
    end

    def next_seq
      @seq += 1
    end

    def records_for(root)
      expanded = File.expand_path(root)
      @records.select { |r| r["path"].start_with?(expanded + File::SEPARATOR) || r["path"] == expanded }
    end

    def shrine_frame(record)
      record["callers"].find { |frame| frame.include?("/lib/shrine.rb:") || frame.include?("shrine/storage/file_system.rb:") || frame.include?("shrine/uploaded_file.rb:") }
    end
  end

  # ---------------------------------------------------------------------------
  # 存储装饰器：包裹真实 Shrine::Storage::FileSystem，在真实 delete 边界记录
  # 存储键与解析后的绝对路径；并实现两类演练策略：
  #   * hold_registry 命中的保全键：记录请求但拒绝物理删除（存储层保全门禁）；
  #   * pending_keys 上的首次删除：按 pending_mode 模拟“收到请求后暂未确认”。
  #       - ack_loss : 底层删除已执行，但确认被扣下并抛 DeleteAckPending（确认丢失）
  #       - deferred : 仅登记请求，不触达底层删除（请求排队、尚未执行）
  # ---------------------------------------------------------------------------
  class InstrumentedStorage
    attr_reader :inner, :name, :ledger, :last_request
    attr_accessor :pending_keys, :pending_mode

    def initialize(inner, name, ledger, hold_registry: nil, pending_keys: [], pending_mode: :ack_loss)
      @inner = inner
      @name = name.to_s
      @ledger = ledger
      @hold_registry = hold_registry
      @pending_keys = pending_keys.dup
      @pending_mode = pending_mode.to_sym
      @pending_consumed = {}
      @last_request = nil
    end

    def upload(io, key, shrine_metadata: nil, **options)
      event = @ledger.record(
        "storage_upload",
        phase: "storage_upload",
        actor: ACTOR_AUTO,
        storage: @name,
        storage_key: key,
        resolved_path: resolved_path(key),
        display_name: shrine_metadata&.dig("filename"),
        result: "uploading"
      )
      @inner.upload(io, key, **options)
      event["result"] = "uploaded"
      event
    end

    def delete(key, **_options)
      path = resolved_path(key)
      request = @ledger.record(
        "storage_delete_request",
        phase: "storage_delete_request",
        actor: ACTOR_AUTO,
        storage: @name,
        storage_key: key,
        requested_path: path,
        boundary: "Shrine::Storage::FileSystem#delete(id) 入口（装饰器包裹真实存储）"
      )
      @last_request = request

      if @hold_registry&.held?(key)
        request["dispatch"] = "blocked_by_hold_gate"
        request["confirmation"] = "refused"
        request["physical_deletion"] = false
        request["note"] = "键处于保全回执有效期内，存储层门禁拒绝删除，未调用底层 FileSystem#delete"
        raise HoldProtected, "storage #{@name.inspect} key #{key.inspect} is under preservation hold #{@hold_registry.hold_id.inspect}; delete refused"
      end

      if @pending_keys.include?(key) && !@pending_consumed[key]
        @pending_consumed[key] = true
        if @pending_mode == :deferred
          request["dispatch"] = "queued_not_dispatched"
          request["confirmation"] = "pending"
          request["physical_deletion"] = false
          request["post_exists"] = @inner.exists?(key)
          request["note"] = "存储已收到删除请求但暂未确认；演练策略为不执行底层删除，等待值班员读回后按原键重试"
          return request
        end

        # ack_loss：真实底层删除已经发生，确认回执被扣下。
        @inner.delete(key)
        request["dispatch"] = "executed_ack_withheld"
        request["confirmation"] = "unconfirmed"
        request["physical_deletion"] = !@inner.exists?(key)
        request["post_exists"] = @inner.exists?(key)
        request["note"] = "底层 FileSystem#delete 已执行（文件已移除），但存储未回确认；模拟删除应答丢失/超时"
        raise DeleteAckPending, "delete for #{@name}/#{key} was applied but the storage confirmation was not received (simulated)"
      end

      @inner.delete(key)
      exists = @inner.exists?(key)
      request["dispatch"] = "executed"
      request["confirmation"] = "confirmed"
      request["physical_deletion"] = !exists
      request["post_exists"] = exists
      request["note"] = exists ? "底层删除调用返回但对象仍存在" : "底层删除完成（FileSystem 对缺失键会吞掉 ENOENT，重试幂等）"
      request
    end

    def exists?(key, **)
      @inner.exists?(key)
    end

    def open(key, **options, &block)
      @inner.open(key, **options, &block)
    end

    def url(key, **options)
      @inner.url(key, **options)
    end

    def path(key)
      @inner.path(key)
    end

    def resolved_path(key)
      @inner.path(key).to_s
    rescue Shrine::Error
      File.expand_path(File.join(@inner.directory.to_s, key.to_s))
    end

    def respond_to_missing?(method, include_private = false)
      @inner.respond_to?(method, include_private) || super
    end

    def method_missing(method, *args, **kwargs, &block)
      @inner.public_send(method, *args, **kwargs, &block)
    end
  end

  # 在真实 Shrine FileSystem 之外加一层只读观测：记录每次 #delete 调用时键是否
  # 已存在、是否正常返回。FileSystem#delete 自身 `rescue Errno::ENOENT`
  # （lib/shrine/storage/file_system.rb:89），所以对已缺失的原键重试会幂等返回。
  class ObservedFileSystem < Shrine::Storage::FileSystem
    attr_reader :delete_observations

    def initialize(*args, **kwargs)
      super
      @delete_observations = []
    end

    def delete(id)
      resolved = path(id)
      existed_before = resolved.exist?
      super(id)
      @delete_observations << {
        "storage" => "file_system",
        "key" => id,
        "path" => resolved.to_s,
        "existed_before_delete" => existed_before,
        "returned_normally" => true,
        "enoent_rescued_by_shrine" => !existed_before
      }
      nil
    rescue Errno::ENOENT
      @delete_observations << {
        "storage" => "file_system",
        "key" => id,
        "path" => resolved.to_s,
        "existed_before_delete" => false,
        "returned_normally" => false,
        "enoent_rescued_by_shrine" => false,
        "raised" => "Errno::ENOENT"
      }
      raise
    end
  end

  # ---------------------------------------------------------------------------
  # 保全登记与回执：按“存储 + 存储键 + 绝对路径 + 摘要”登记保全对象，
  # 回执带条目摘要指纹；值班员读回时逐项重算 sha256 核验。
  # ---------------------------------------------------------------------------
  class HoldRegistry
    attr_reader :hold_id, :issued_at, :entries

    def initialize(hold_id: HOLD_ID, issued_at: Drill.now_utc, entries: [])
      @hold_id = hold_id
      @issued_at = issued_at
      @entries = entries
    end

    def issue!(ticket_id:, display_name:, storage:, key:, path:, sha256:, size:)
      entry = {
        "entry_id" => "HRE-#{SecureRandom.hex(4)}",
        "ticket_id" => ticket_id,
        "display_name" => display_name,
        "storage" => storage,
        "storage_key" => key,
        "path" => path,
        "sha256" => sha256,
        "size" => size,
        "issued_at" => Drill.now_utc
      }
      @entries << entry
      entry
    end

    def held?(key)
      @entries.any? { |e| e["storage_key"] == key }
    end

    def digest
      payload = @entries.map { |e| e.slice("storage", "storage_key", "path", "sha256", "size") }
      Digest::SHA256.hexdigest(JSON.generate(payload.sort_by { |e| e["storage_key"] }))
    end

    def receipt
      {
        "receipt_type" => "preservation-hold-receipt/v1",
        "hold_id" => @hold_id,
        "issued_at" => @issued_at,
        "issuer" => "保全登记台（演练）",
        "scope" => "工单 WO-2026-1101-HOLD 关联的保全期原件；相同显示名不构成同一对象",
        "entry_count" => @entries.size,
        "receipt_digest" => digest,
        "entries" => @entries
      }
    end

    def write!(reports_dir)
      FileUtils.mkdir_p(reports_dir)
      path = File.join(reports_dir, "hold-receipt.json")
      File.write(path, JSON.pretty_generate(receipt) + "\n")
      path
    end

    def self.load(path)
      data = JSON.parse(File.read(path))
      new(hold_id: data["hold_id"], issued_at: data["issued_at"], entries: data["entries"] || [])
    end

    def verify!
      @entries.map do |entry|
        exists = File.exist?(entry["path"])
        actual_sha = exists ? Drill.sha256_file(entry["path"]) : nil
        actual_size = exists ? File.size(entry["path"]) : nil
        {
          "entry_id" => entry["entry_id"],
          "hold_id" => @hold_id,
          "display_name" => entry["display_name"],
          "storage" => entry["storage"],
          "storage_key" => entry["storage_key"],
          "path" => entry["path"],
          "receipt_sha256" => entry["sha256"],
          "readback_sha256" => actual_sha,
          "receipt_size" => entry["size"],
          "readback_size" => actual_size,
          "exists" => exists,
          "sha_match" => exists && actual_sha == entry["sha256"],
          "size_match" => exists && actual_size == entry["size"]
        }
      end
    end
  end

  # ---------------------------------------------------------------------------
  # 值班员目录读回：枚举演练运行目录，并对三个关键对象做存在性/摘要读回。
  # ---------------------------------------------------------------------------
  class Readback
    def self.scan(runtime_dir, targets:, actor:)
      roots = {}
      %w[source-temp ingest-store hold-store clean-store records].each do |relative|
        root = File.join(runtime_dir, relative)
        files = []
        if Dir.exist?(root)
          Pathname(root).find.sort.each do |path|
            next unless path.file?

            files << {
              "relative" => path.relative_path_from(Pathname(root)).to_s,
              "path" => path.to_s,
              "size" => path.size,
              "sha256" => Drill.sha256_file(path.to_s)
            }
          end
        end
        roots[relative] = {
          "root" => root,
          "root_exists" => Dir.exist?(root),
          "file_count" => files.size,
          "files" => files.sort_by { |f| f["relative"] }
        }
      end

      target_status = {}
      targets.each do |raw_key, target|
        key = raw_key.to_s
        path = target[:path] || target["path"]
        exists = File.exist?(path)
        target_status[key] = {
          "role" => target[:role] || target["role"],
          "display_name" => target[:display_name] || target["display_name"],
          "storage" => target[:storage] || target["storage"],
          "key" => target[:key] || target["key"],
          "path" => path,
          "exists" => exists,
          "size" => exists ? File.size(path) : nil,
          "sha256" => exists ? Drill.sha256_file(path) : nil
        }
      end

      {
        "readback_type" => "directory-readback/v1",
        "scanned_at" => Drill.now_utc,
        "scanned_local" => Drill.now_local,
        "actor" => actor,
        "runtime_dir" => File.expand_path(runtime_dir),
        "roots" => roots,
        "targets" => target_status
      }
    end
  end
end

module Drill
  # ---------------------------------------------------------------------------
  # 演练编排：准备现场 → 同名件双场景 → 普通附件首试（未确认）→ 交接；
  # 值班员阶段：读回目录/保全回执 → 按原存储键重试 → 逐项核对 → 定稿工单。
  # ---------------------------------------------------------------------------
  class Session
    attr_reader :base_dir, :runtime_dir, :reports_dir, :ledger, :handoff, :mode,
                :shrines, :storages, :registry, :run_token,
                :readback, :hold_checks, :retry_verification, :facts

    def initialize(base_dir:, mode: :ack_loss, ledger: nil, handoff: nil, resumed: false)
      @base_dir = File.expand_path(base_dir)
      @runtime_dir = File.join(@base_dir, "runtime")
      @reports_dir = File.join(@base_dir, "reports")
      @mode = mode.to_sym
      @ledger = ledger || Ledger.new
      @handoff = handoff
      @resumed = resumed
      @facts = {}
    end

    def self.start(base_dir:, mode: :ack_loss)
      new(base_dir: base_dir, mode: mode)
    end

    def self.resume(base_dir)
      reports = File.join(File.expand_path(base_dir), "reports")
      ledger = Ledger.load(File.join(reports, "work-order.json"))
      handoff = JSON.parse(File.read(File.join(reports, "handoff.json")))
      new(base_dir: base_dir, ledger: ledger, handoff: handoff, resumed: true)
    end

    # ---- 阶段一：编排器执行 -------------------------------------------------
    def run_prepare!
      FileUtils.rm_rf(@runtime_dir) unless @resumed
      FileUtils.mkdir_p(File.join(@runtime_dir, "source-temp"))
      FileUtils.mkdir_p(File.join(@runtime_dir, "records"))
      FileUtils.rm_rf(@reports_dir)
      FileUtils.mkdir_p(@reports_dir)
      DeletionTrace.install!

      @run_token = SecureRandom.hex(4)
      build_environment!

      run_temp_source_step!
      run_held_step!
      run_normal_first_attempt!

      write_handoff!
      @ledger.status = "awaiting_oncall"
      @ledger.write_reports!(@reports_dir)
      write_deletion_requests!
      write_trace!
      WorkOrderRenderer.write_markdown(self)
      self
    end

    # ---- 阶段二：值班员执行 -------------------------------------------------
    def run_oncall!
      DeletionTrace.install!
      rebuild_environment_for_resume! if @resumed
      raise "缺少交接文件 handoff.json" unless @handoff

      run_oncall_readback!
      run_oncall_hold_receipt!
      run_oncall_retry!
      build_retry_verification!
      File.write(
        File.join(@reports_dir, "retry-verification.json"),
        JSON.pretty_generate(@retry_verification) + "\n"
      )

      @ledger.record(
        "oncall_reconciliation_completed",
        phase: "reconciliation",
        actor: ACTOR_ONCALL,
        retry_verification: "reports/retry-verification.json",
        conclusion: @retry_verification["overall_conclusion"]
      )
      @ledger.status = "completed"
      @ledger.write_reports!(@reports_dir)
      write_deletion_requests!
      write_trace!
      WorkOrderRenderer.write_markdown(self)
      @retry_verification
    end

    def run_full!
      run_prepare!
      run_oncall!
      self
    end

    private

    def build_environment!
      @registry ||= HoldRegistry.new
      @shrines = {}
      @storages = {}

      ingest_fs = ObservedFileSystem.new(File.join(@runtime_dir, "ingest-store"))
      @storages["ingest"] = InstrumentedStorage.new(ingest_fs, "ingest", @ledger)
      ingest_shrine = Class.new(Shrine)
      ingest_shrine.storages[:ingest] = @storages["ingest"]
      ingest_shrine.plugin :delete_raw
      @shrines["ingest"] = ingest_shrine

      hold_fs = ObservedFileSystem.new(File.join(@runtime_dir, "hold-store"))
      @storages["hold"] = InstrumentedStorage.new(hold_fs, "hold", @ledger, hold_registry: @registry)
      hold_shrine = Class.new(Shrine)
      hold_shrine.storages[:hold] = @storages["hold"]
      hold_shrine.plugin :keep_files
      @shrines["hold"] = hold_shrine

      clean_fs = ObservedFileSystem.new(File.join(@runtime_dir, "clean-store"))
      @storages["clean"] = InstrumentedStorage.new(clean_fs, "clean", @ledger, pending_mode: @mode)
      clean_shrine = Class.new(Shrine)
      clean_shrine.storages[:clean] = @storages["clean"]
      @shrines["clean"] = clean_shrine
    end

    def rebuild_environment_for_resume!
      @registry = HoldRegistry.load(File.join(@reports_dir, "hold-receipt.json"))
      build_environment!
      # 首次“暂未确认”故障只注入一次；值班员重试是显式的第二次请求，存储恢复正常确认。
      @storages["clean"].pending_keys = []
    end

    def record_store_path(ticket_id)
      File.join(@runtime_dir, "records", "#{ticket_id}.json")
    end

    def write_record(row)
      path = record_store_path(row["ticket_id"])
      File.write(path, JSON.pretty_generate(row) + "\n")
      path
    end

    # T1：与保全件同名的上传临时源；上传结束后走 delete_raw 的真实源清理。
    def run_temp_source_step!
      source_path = File.join(@runtime_dir, "source-temp", SAME_DISPLAY)
      content = [
        "[T1-UPLOAD-TEMP-SOURCE]",
        "work_order=#{WORK_ORDER_ID}",
        "run_token=#{@run_token}",
        "display_name=#{SAME_DISPLAY}",
        "role=upload-temp-source（delete_raw 边界内的原始 IO 路径）",
        "drill=FB-20261208-WORK-58606"
      ].join("\n") + "\n"
      File.write(source_path, content)
      source_sha = Drill.sha256_hex(content)

      @ledger.record(
        "temp_source_created",
        phase: "upload_prepare",
        actor: ACTOR_AUTO,
        object: "上传临时文件 T1",
        role: "upload_temp_source",
        display_name: SAME_DISPLAY,
        path: source_path,
        size: content.bytesize,
        sha256: source_sha
      )

      ingest_key = "ingest/wo58606/temp/#{SecureRandom.hex(6)}.dat"
      source_io = File.open(source_path, "rb")
      t1 = @shrines["ingest"].new(:ingest).upload(
        source_io,
        location: ingest_key,
        metadata: { "filename" => SAME_DISPLAY, "drill_role" => "upload-temp" }
      )

      trace_record = DeletionTrace.records.reverse.find { |r| r["path"] == File.expand_path(source_path) }
      shrine_frame = trace_record ? DeletionTrace.shrine_frame(trace_record) : nil
      source_removed = !File.exist?(source_path)
      ingest_path = @storages["ingest"].resolved_path(ingest_key)

      @ledger.record(
        "raw_source_delete_request",
        phase: "source_cleanup_after_upload",
        actor: ACTOR_AUTO,
        object: "上传临时文件 T1 的源文件清理（delete_raw）",
        role: "upload_temp_source",
        display_name: SAME_DISPLAY,
        delete_api: "File.unlink(io.path)（Shrine::InstanceMethods#_upload 的 ensure 分支，delete_raw 传入 delete:true）",
        requested_path: File.expand_path(source_path),
        storage: "ingest",
        storage_key: ingest_key,
        uploaded_copy_path: ingest_path,
        uploaded_metadata_filename: t1.metadata["filename"],
        trace_shrine_frame: shrine_frame,
        trace_callers: trace_record ? trace_record["callers"].first(8) : [],
        trace_raised: trace_record ? trace_record["raised"] : nil,
        confirmed: source_removed,
        outcome: source_removed ? "源路径已实际 unlink" : "源文件仍存在（异常）"
      )

      @facts[:temp] = {
        source_path: source_path, source_sha256: source_sha, source_removed: source_removed,
        storage: "ingest", key: ingest_key, path: ingest_path,
        display_name: t1.metadata["filename"]
      }
    end

    # H1：保全中的已存附件；同名但不同存储键；解除关联走 keep_files 入口，对象继续可读。
    def run_held_step!
      ticket_id = "WO-2026-1101-HOLD"
      hold_key = "hold/wo58606/preserved/#{SecureRandom.hex(6)}.dat"
      content = [
        "[H1-HELD-ORIGINAL]",
        "hold_id=#{HOLD_ID}",
        "work_order=#{WORK_ORDER_ID}",
        "run_token=#{@run_token}",
        "display_name=#{SAME_DISPLAY}",
        "role=preserved-stored-original（保全期原件，禁止物理删除）",
        "drill=FB-20261208-WORK-58606"
      ].join("\n") + "\n"

      h1 = @shrines["hold"].new(:hold).upload(
        StringIO.new(content),
        location: hold_key,
        metadata: { "filename" => SAME_DISPLAY, "drill_role" => "held-stored" }
      )
      hold_path = @storages["hold"].resolved_path(hold_key)
      hold_sha = Drill.sha256_hex(content)

      entry = @registry.issue!(
        ticket_id: ticket_id, display_name: SAME_DISPLAY, storage: "hold",
        key: hold_key, path: hold_path, sha256: hold_sha, size: content.bytesize
      )
      receipt_path = @registry.write!(@reports_dir)

      record_path = write_record(
        "ticket_id" => ticket_id,
        "title" => "旧反馈附件工单（保全期）",
        "state" => "active",
        "hold_id" => HOLD_ID,
        "attachment" => {
          "storage" => "hold", "key" => hold_key, "display_name" => SAME_DISPLAY,
          "sha256" => hold_sha, "size" => content.bytesize
        },
        "attachment_data" => h1.to_json,
        "updated_at" => Drill.now_local
      )
      @ledger.record(
        "ticket_record_committed",
        phase: "record_store",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        record_path: record_path,
        state: "active",
        storage: "hold",
        storage_key: hold_key
      )

      # 顺序第 1 步：解除附件关联，把记录里的 attachment_data 清空并落盘（记录移除）。
      detached_row = JSON.parse(File.read(record_path))
      detached_row["attachment_data"] = nil
      detached_row["state"] = "association_detached"
      detached_row["detached_at"] = Drill.now_local
      File.write(record_path, JSON.pretty_generate(detached_row) + "\n")
      @ledger.record(
        "record_association_detached",
        phase: "record_removal",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        record_path: record_path,
        order_position: 1,
        order_note: "先移除工单记录中的附件关联并提交；此时尚未调用任何底层删除",
        removed_attachment: { "storage" => "hold", "storage_key" => hold_key, "display_name" => SAME_DISPLAY }
      )

      # 顺序第 2 步：进入 Shrine 真实销毁入口（与 ActiveRecord after_commit(:destroy)
      # 回调里的 Attacher#destroy_attached 完全同一入口）。keep_files 把 destroy? 覆盖为 false。
      attacher = @shrines["hold"]::Attacher.new(store: :hold)
      attacher.load_data(JSON.parse(h1.to_json))
      predicate = attacher.send(:destroy?)
      @ledger.record(
        "shrine_destroy_entry_invoked",
        phase: "shrine_destruction_path",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        order_position: 2,
        entry: "Shrine::Attacher#destroy_attached",
        destroy_predicate: predicate,
        predicate_source: "Shrine::Plugins::KeepFiles::AttacherMethods#destroy? => false",
        result: predicate ? "将调用 Attacher#destroy → UploadedFile#delete" : "短路：不调用 UploadedFile#delete，存储侧无删除请求",
        plugin_evidence: "lib/shrine/plugins/keep_files.rb:8"
      )
      attacher.destroy_attached

      # 保全件必须继续可读：用真实 FileSystem#open 取回二进制 IO 读回并按字节比对
      # （FileSystem#open 返回 IO 而非 yield；binmode 读取为 ASCII-8BIT，用 String#b
      # 与 UTF-8 源串按字节比较）。
      read_io = @storages["hold"].open(hold_key)
      read_back = read_io.read
      read_io.close
      readable_match = read_back.b == content.b
      @ledger.record(
        "held_object_readable_after_detach",
        phase: "post_check",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        storage: "hold",
        storage_key: hold_key,
        path: hold_path,
        exists: File.exist?(hold_path),
        open_read_ok: !read_back.nil?,
        content_matches: readable_match,
        bytes_read: read_back&.bytesize
      )

      # 保全控制演练：即使绕过 keep_files 直接走 UploadedFile#delete 的真实路径，
      # 存储层保全门禁也要按原存储键拒绝；请求路径与键同样入账。
      probe_error = nil
      begin
        h1.delete
      rescue Drill::HoldProtected => e
        probe_error = e.message
      end
      @ledger.record(
        "hold_gate_control_probe",
        phase: "hold_control_verification",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        storage: "hold",
        storage_key: hold_key,
        requested_path: hold_path,
        call_path: "Shrine::UploadedFile#delete → InstrumentedStorage#delete → HoldRegistry#held? 门禁",
        blocked: !probe_error.nil?,
        refusal: probe_error,
        held_still_exists: File.exist?(hold_path),
        receipt_path: receipt_path
      )

      @facts[:held] = {
        ticket_id: ticket_id, display_name: SAME_DISPLAY, storage: "hold",
        key: hold_key, path: hold_path, sha256: hold_sha, size: content.bytesize,
        content: content, receipt_path: receipt_path, gate_blocked: !probe_error.nil?,
        readable_match: readable_match
      }
    end

    # N1：允许清理的普通附件；记录移除后走 Shrine 删除路径，存储首删暂未确认。
    def run_normal_first_attempt!
      ticket_id = "WO-2026-1102-CLEAN"
      normal_key = "clean/wo58606/normal/#{SecureRandom.hex(6)}.dat"
      content = [
        "[N1-NORMAL-CLEANABLE]",
        "work_order=#{WORK_ORDER_ID}",
        "run_token=#{@run_token}",
        "display_name=#{NORMAL_DISPLAY}",
        "role=normal-attachment-cleanup-allowed",
        "drill=FB-20261208-WORK-58606"
      ].join("\n") + "\n"

      n1 = @shrines["clean"].new(:clean).upload(
        StringIO.new(content),
        location: normal_key,
        metadata: { "filename" => NORMAL_DISPLAY, "drill_role" => "normal-cleanable" }
      )
      normal_path = @storages["clean"].resolved_path(normal_key)
      normal_sha = Drill.sha256_hex(content)

      record_path = write_record(
        "ticket_id" => ticket_id,
        "title" => "旧反馈附件工单（普通、允许清理）",
        "state" => "active",
        "attachment" => {
          "storage" => "clean", "key" => normal_key, "display_name" => NORMAL_DISPLAY,
          "sha256" => normal_sha, "size" => content.bytesize
        },
        "attachment_data" => n1.to_json,
        "updated_at" => Drill.now_local
      )
      @ledger.record(
        "ticket_record_committed",
        phase: "record_store",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        record_path: record_path,
        state: "active",
        storage: "clean",
        storage_key: normal_key
      )

      # 顺序第 1 步：移除工单记录（行文件删除 + 墓碑），先于底层删除请求。
      File.delete(record_path)
      tombstone_path = File.join(@runtime_dir, "records", "#{ticket_id}.tombstone.json")
      File.write(
        tombstone_path,
        JSON.pretty_generate(
          "ticket_id" => ticket_id,
          "state" => "record_removed",
          "removed_at" => Drill.now_local,
          "reason" => "旧附件清理演练：记录移除先于底层删除",
          "removed_attachment" => {
            "storage" => "clean", "storage_key" => normal_key,
            "display_name" => NORMAL_DISPLAY, "sha256" => normal_sha, "size" => content.bytesize
          }
        ) + "\n"
      )
      @ledger.record(
        "record_removed_committed",
        phase: "record_removal",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        record_path: record_path,
        tombstone_path: tombstone_path,
        order_position: 1,
        order_note: "工单记录已移除并写墓碑；这是时间线上第一个完成的清理动作",
        removed_attachment: { "storage" => "clean", "storage_key" => normal_key, "display_name" => NORMAL_DISPLAY }
      )

      # 顺序第 2 步：Shrine 销毁入口 → UploadedFile#delete → 存储 delete（注入未确认）。
      clean_storage = @storages["clean"]
      clean_storage.pending_keys = [normal_key]
      clean_storage.pending_mode = @mode

      attacher = @shrines["clean"]::Attacher.new(store: :clean)
      attacher.load_data(JSON.parse(n1.to_json))
      predicate = attacher.send(:destroy?)
      @ledger.record(
        "shrine_destroy_entry_invoked",
        phase: "shrine_destruction_path",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        order_position: 2,
        entry: "Shrine::Attacher#destroy_attached",
        destroy_predicate: predicate,
        predicate_source: "默认 Attacher#destroy? = attached? && !cached?（存储键 clean 非 cache）",
        call_chain: "destroy_attached → destroy → UploadedFile#delete → Shrine::Storage::FileSystem#delete",
        plugin_evidence: "lib/shrine/attacher.rb:201, lib/shrine/uploaded_file.rb:201, lib/shrine/storage/file_system.rb:85"
      )

      first_request = nil
      error_class = nil
      begin
        attacher.destroy_attached
        first_request = clean_storage.last_request
      rescue Drill::DeleteAckPending => e
        error_class = e.class.name
        first_request = clean_storage.last_request
      end

      @ledger.record(
        "normal_first_delete_unconfirmed",
        phase: "delete_ack_wait",
        actor: ACTOR_AUTO,
        ticket_id: ticket_id,
        storage: "clean",
        storage_key: normal_key,
        requested_path: normal_path,
        first_request_seq: first_request ? first_request["seq"] : nil,
        dispatch: first_request ? first_request["dispatch"] : nil,
        confirmation: first_request ? first_request["confirmation"] : nil,
        physical_deletion: first_request ? first_request["physical_deletion"] : nil,
        error_class: error_class,
        handoff_note: "存储收到删除请求后暂未确认；暂停并移交值班员读回目录与保全回执"
      )

      @facts[:normal_first] = {
        ticket_id: ticket_id, display_name: NORMAL_DISPLAY, storage: "clean",
        key: normal_key, path: normal_path, sha256: normal_sha, size: content.bytesize,
        mode: @mode.to_s, first_request_seq: first_request ? first_request["seq"] : nil,
        confirmation: first_request ? first_request["confirmation"] : nil,
        dispatch: first_request ? first_request["dispatch"] : nil,
        physical_deletion: first_request ? first_request["physical_deletion"] : nil,
        error_class: error_class
      }
    end

    def write_handoff!
      temp = @facts[:temp]
      held = @facts[:held]
      normal = @facts[:normal_first]
      @handoff = {
        "work_order_id" => WORK_ORDER_ID,
        "question_id" => QUESTION_ID,
        "generated_at" => Drill.now_utc,
        "status" => "awaiting_oncall",
        "pending_mode" => @mode.to_s,
        "next_actor" => ACTOR_ONCALL,
        "next_command" => ".feedback/bundle-env exec ruby drill/oncall_reconcile.rb",
        "objects" => {
          "temp_source" => {
            "role" => "上传临时文件（delete_raw 源清理）",
            "display_name" => SAME_DISPLAY,
            "source_path" => temp[:source_path],
            "source_removed" => temp[:source_removed],
            "storage" => temp[:storage],
            "key" => temp[:key],
            "path" => temp[:path]
          },
          "held" => {
            "role" => "保全中的已存附件",
            "ticket_id" => held[:ticket_id],
            "display_name" => held[:display_name],
            "hold_id" => HOLD_ID,
            "storage" => held[:storage],
            "key" => held[:key],
            "path" => held[:path],
            "sha256" => held[:sha256],
            "size" => held[:size],
            "receipt" => "reports/hold-receipt.json"
          },
          "normal" => {
            "role" => "允许清理的普通附件（首删未确认）",
            "ticket_id" => normal[:ticket_id],
            "display_name" => normal[:display_name],
            "storage" => normal[:storage],
            "key" => normal[:key],
            "path" => normal[:path],
            "sha256" => normal[:sha256],
            "size" => normal[:size],
            "first_delete_request_seq" => normal[:first_request_seq],
            "dispatch" => normal[:dispatch],
            "confirmation" => normal[:confirmation],
            "physical_deletion_at_first_request" => normal[:physical_deletion]
          }
        },
        "artifacts" => {
          "work_order_md" => "reports/work-order.md",
          "work_order_json" => "reports/work-order.json",
          "events_jsonl" => "reports/events.jsonl",
          "deletion_requests" => "reports/deletion-requests.json",
          "directory_readback" => "reports/directory-readback.json",
          "hold_receipt" => "reports/hold-receipt.json",
          "hold_verification" => "reports/hold-receipt-verification.json",
          "retry_verification" => "reports/retry-verification.json",
          "unlink_trace" => "reports/file-unlink-trace.json"
        }
      }
      File.write(File.join(@reports_dir, "handoff.json"), JSON.pretty_generate(@handoff) + "\n")
    end

    # ---- 值班员阶段实现 -----------------------------------------------------
    def run_oncall_readback!
      objects = @handoff["objects"]
      targets = {
        "temp_source" => {
          role: "上传临时源（delete_raw 目标路径）",
          display_name: SAME_DISPLAY,
          path: objects["temp_source"]["source_path"]
        },
        "ingest_copy" => {
          role: "同名上传在 ingest 存储的副本",
          display_name: SAME_DISPLAY,
          storage: "ingest",
          key: objects["temp_source"]["key"],
          path: objects["temp_source"]["path"]
        },
        "held_object" => {
          role: "保全中的已存附件（应继续可读）",
          display_name: SAME_DISPLAY,
          storage: "hold",
          key: objects["held"]["key"],
          path: objects["held"]["path"]
        },
        "normal_object" => {
          role: "普通附件（首删后状态待读回）",
          display_name: NORMAL_DISPLAY,
          storage: "clean",
          key: objects["normal"]["key"],
          path: objects["normal"]["path"]
        }
      }
      @readback = Readback.scan(@runtime_dir, targets: targets, actor: ACTOR_ONCALL)
      File.write(File.join(@reports_dir, "directory-readback.json"), JSON.pretty_generate(@readback) + "\n")

      targets_status = @readback["targets"]
      held_sha_match = targets_status["held_object"]["sha256"] == objects["held"]["sha256"]
      @ledger.record(
        "oncall_directory_readback",
        phase: "oncall_readback",
        actor: ACTOR_ONCALL,
        report: "reports/directory-readback.json",
        roots_scanned: @readback["roots"].keys,
        findings: {
          temp_source_exists: targets_status["temp_source"]["exists"],
          ingest_copy_exists: targets_status["ingest_copy"]["exists"],
          held_object_exists: targets_status["held_object"]["exists"],
          held_sha_match: held_sha_match,
          normal_object_exists_before_retry: targets_status["normal_object"]["exists"]
        }
      )
    end

    def run_oncall_hold_receipt!
      @hold_checks = @registry.verify!
      verification = {
        "verification_type" => "hold-receipt-readback/v1",
        "verified_at" => Drill.now_utc,
        "actor" => ACTOR_ONCALL,
        "receipt" => "reports/hold-receipt.json",
        "hold_id" => @registry.hold_id,
        "all_match" => @hold_checks.all? { |c| c["exists"] && c["sha_match"] && c["size_match"] },
        "checks" => @hold_checks
      }
      File.write(File.join(@reports_dir, "hold-receipt-verification.json"), JSON.pretty_generate(verification) + "\n")
      @ledger.record(
        "oncall_hold_receipt_read",
        phase: "oncall_readback",
        actor: ACTOR_ONCALL,
        receipt: "reports/hold-receipt.json",
        verification: "reports/hold-receipt-verification.json",
        all_match: verification["all_match"],
        entries: @hold_checks.map { |c| c.slice("storage_key", "exists", "sha_match", "size_match") }
      )
    end

    def run_oncall_retry!
      normal = @handoff["objects"]["normal"]
      clean_shrine = @shrines["clean"]

      # 按“原存储键”重建 Shrine UploadedFile，再走真实 #delete 路径重试一次。
      retry_file = clean_shrine.uploaded_file(
        "id" => normal["key"],
        "storage" => normal["storage"],
        "metadata" => { "filename" => normal["display_name"], "drill_role" => "normal-cleanable" }
      )
      key_matches = retry_file.id == normal["key"] && retry_file.data["storage"] == normal["storage"]

      retry_error = nil
      begin
        retry_file.delete
      rescue StandardError => e
        retry_error = "#{e.class}: #{e.message}"
      end

      retry_request = @storages["clean"].last_request
      final_exists = @storages["clean"].exists?(normal["key"])
      fs_observation = @storages["clean"].inner.delete_observations&.last
      trace_record = DeletionTrace.records.reverse.find { |r| r["path"] == File.expand_path(normal["path"]) }
      idempotent_missing_retry =
        fs_observation.is_a?(Hash) &&
        fs_observation["existed_before_delete"] == false &&
        fs_observation["returned_normally"] == true

      @ledger.record(
        "oncall_retry_by_original_key",
        phase: "retry_original_key",
        actor: ACTOR_ONCALL,
        original_storage_key: normal["key"],
        retry_storage_key: retry_file.id,
        key_matches_original: key_matches,
        call_path: "CleanShrine.uploaded_file(原键数据) → Shrine::UploadedFile#delete → InstrumentedStorage#delete → Shrine::Storage::FileSystem#delete",
        request_seq: retry_request ? retry_request["seq"] : nil,
        dispatch: retry_request ? retry_request["dispatch"] : nil,
        confirmation: retry_request ? retry_request["confirmation"] : nil,
        physical_deletion: retry_request ? retry_request["physical_deletion"] : nil,
        post_exists: retry_request ? retry_request["post_exists"] : nil,
        filesystem_observation: fs_observation,
        idempotent_missing_key_retry: idempotent_missing_retry,
        trace_raised: trace_record ? trace_record["raised"] : nil,
        error: retry_error,
        final_exists: final_exists
      )

      @retry_facts = {
        key_matches: key_matches,
        request: retry_request,
        error: retry_error,
        final_exists: final_exists,
        fs_observation: fs_observation,
        idempotent_missing_retry: idempotent_missing_retry,
        trace_raised: trace_record ? trace_record["raised"] : nil
      }
    end

    def build_retry_verification!
      objects = @handoff["objects"]
      readback_targets = @readback["targets"]
      normal = objects["normal"]
      mode = @handoff["pending_mode"]

      normal_existed_before_retry = readback_targets["normal_object"]["exists"]
      first_already_completed =
        normal["dispatch"] == "executed_ack_withheld" ||
        (mode == "ack_loss" && normal["physical_deletion_at_first_request"] == true && normal_existed_before_retry == false)

      if first_already_completed
        normal_verdict = "首次删除请求在存储侧已经完成物理移除，缺失的只是确认回执；值班员读回目录时该键已不存在，按原存储键重试命中 FileSystem#delete 的 ENOENT 幂等分支，本次重试为已完成项的幂等确认。"
        completed_item = "普通附件 N1 的底层删除（首次请求即已物理完成，确认丢失）"
      elsif mode == "deferred"
        normal_verdict = "首次请求仅被存储登记为暂未确认、未执行物理删除；值班员读回目录时对象仍在；按原存储键重试后真实删除完成。"
        completed_item = "普通附件 N1 的底层删除（重试时完成）"
      else
        normal_verdict = "状态需人工复核：读回与首删策略不一致。"
        completed_item = "待复核"
      end

      held_all_match = @hold_checks.all? { |c| c["exists"] && c["sha_match"] }
      @retry_verification = {
        "verification_type" => "retry-reconciliation/v1",
        "work_order_id" => WORK_ORDER_ID,
        "verified_at" => Drill.now_utc,
        "actor" => ACTOR_ONCALL,
        "pending_mode" => mode,
        "items" => [
          {
            "item" => "T1 上传临时文件（与保全件同名）",
            "display_name" => SAME_DISPLAY,
            "identity" => { "storage" => objects["temp_source"]["storage"], "storage_key" => objects["temp_source"]["key"], "requested_delete_path" => objects["temp_source"]["source_path"] },
            "action" => "上传结束后 delete_raw 源文件清理",
            "readback" => { "exists" => readback_targets["temp_source"]["exists"] },
            "state" => "源路径已清理，上传副本在 ingest 存储保留",
            "completed" => true
          },
          {
            "item" => "H1 保全中的已存附件（与临时源同名）",
            "display_name" => SAME_DISPLAY,
            "identity" => { "storage" => objects["held"]["storage"], "storage_key" => objects["held"]["key"], "path" => objects["held"]["path"] },
            "action" => "解除工单关联（keep_files 短路）+ 存储层保全门禁",
            "hold_receipt" => "reports/hold-receipt.json",
            "readback" => { "exists" => readback_targets["held_object"]["exists"], "sha256_match" => held_all_match },
            "state" => "保全对象继续可读，摘要与保全回执一致，未发生物理删除",
            "completed" => "protected_intact"
          },
          {
            "item" => "N1 允许清理的普通附件",
            "display_name" => NORMAL_DISPLAY,
            "identity" => { "storage" => normal["storage"], "storage_key" => normal["key"], "path" => normal["path"] },
            "record_removal_order" => "工单记录移除（墓碑）先于 storage_delete_request 事件",
            "first_request" => {
              "request_seq" => normal["first_delete_request_seq"],
              "dispatch" => normal["dispatch"],
              "confirmation" => normal["confirmation"],
              "physical_deletion_at_first_request" => normal["physical_deletion_at_first_request"]
            },
            "readback_before_retry" => {
              "exists" => normal_existed_before_retry,
              "sha256" => readback_targets["normal_object"]["sha256"]
            },
            "state" => first_already_completed ? "首删请求已物理完成（确认丢失）；读回确认缺失，原键重试幂等" : "首删仅登记未执行；读回仍在，原键重试完成删除",
            "retry_by_original_key" => {
              "original_key" => normal["key"],
              "retry_key" => @retry_facts[:key_matches] ? normal["key"] : nil,
              "key_matches_original" => @retry_facts[:key_matches],
              "request_seq" => @retry_facts[:request]&.dig("seq"),
              "dispatch" => @retry_facts[:request]&.dig("dispatch"),
              "confirmation" => @retry_facts[:request]&.dig("confirmation"),
              "filesystem_observation" => @retry_facts[:fs_observation],
              "idempotent_missing_key" => @retry_facts[:idempotent_missing_retry] == true,
              "trace_enoent" => @retry_facts[:trace_raised].to_s.include?("Errno::ENOENT"),
              "error" => @retry_facts[:error],
              "final_exists" => @retry_facts[:final_exists]
            },
            "verdict" => normal_verdict,
            "completed" => first_already_completed || mode == "deferred"
          }
        ],
        "which_item_already_completed" => completed_item,
        "overall_conclusion" => [
          "顺序已在工单事件流中固定：记录移除/关联解除（record_*）→ Shrine 销毁入口（shrine_destroy_entry_invoked）→ 存储删除请求（storage_delete_request，含真实路径与存储键）→ 确认/读回/重试。",
          "同名的 T1 临时源已按 delete_raw 边界清理；同名的 H1 保全对象凭独立存储键与保全回执继续可读，未按显示名误删。",
          "N1 首删未确认后，值班员读回目录与保全回执并按原存储键重试：#{normal_verdict}"
        ].join("\n")
      }
    end

    def write_deletion_requests!
      payload = {
        "report_type" => "deletion-requests/v1",
        "generated_at" => Drill.now_utc,
        "note" => "按事件顺序列出演练中真正到达删除边界的请求；requested_path 为解析后的绝对路径，storage_key 为 Shrine 存储键（delete_raw 源清理无 Shrine 键，关联本次上传的 ingest 键）。",
        "requests" => @ledger.deletion_requests.each_with_index.map do |event, index|
          { "dr_id" => format("DR-%03d", index + 1) }.merge(event)
        end
      }
      File.write(File.join(@reports_dir, "deletion-requests.json"), JSON.pretty_generate(payload) + "\n")
    end

    def write_trace!
      path = File.join(@reports_dir, "file-unlink-trace.json")
      existing_records = []
      if File.exist?(path)
        begin
          existing_records = JSON.parse(File.read(path))["records"] || []
        rescue JSON::ParserError
          existing_records = []
        end
      end
      current_records = DeletionTrace.records_for(@runtime_dir)
      merged = (existing_records + current_records).uniq { |record| record["trace_id"] }
      payload = {
        "trace_type" => "file-unlink-boundary-trace/v1",
        "generated_at" => Drill.now_utc,
        "note" => "File.delete/File.unlink 边界追踪；覆盖 delete_raw 的 File.unlink(io.path) 与 FileSystem#delete 的 Pathname#delete。阶段一与值班员阶段的记录按 trace_id 合并。",
        "records" => merged
      }
      File.write(path, JSON.pretty_generate(payload) + "\n")
    end
  end
end

module Drill
  # ---------------------------------------------------------------------------
  # 工单渲染：把事件账本与各阶段证据渲染成值班员可读的 Markdown 工单。
  # ---------------------------------------------------------------------------
  class WorkOrderRenderer
    EVENT_LABELS = {
      "temp_source_created" => "创建同名上传临时源",
      "storage_upload" => "存储上传（Shrine upload 边界）",
      "storage_delete_request" => "存储删除请求（真实 delete 边界，记录键与路径）",
      "raw_source_delete_request" => "delete_raw 上传后源文件清理（真实 unlink 路径）",
      "ticket_record_committed" => "工单附件记录落盘",
      "record_association_detached" => "解除保全件附件关联（记录移除并提交）",
      "record_removed_committed" => "普通附件工单记录移除（行删除+墓碑）",
      "shrine_destroy_entry_invoked" => "进入 Shrine 销毁入口 destroy_attached",
      "held_object_readable_after_detach" => "保全件 detach 后真实 open 读回比对",
      "hold_gate_control_probe" => "保全门禁控制探针（直接 Delete 被拒）",
      "normal_first_delete_unconfirmed" => "普通附件首删：存储收到请求但暂未确认",
      "oncall_directory_readback" => "值班员读回目录",
      "oncall_hold_receipt_read" => "值班员读保全回执并逐项核验摘要",
      "oncall_retry_by_original_key" => "值班员按原存储键重试一次",
      "oncall_reconciliation_completed" => "值班员完成逐项核对与定稿"
    }.freeze

    def self.write_markdown(session)
      path = File.join(session.reports_dir, "work-order.md")
      File.write(path, render(session) + "\n")
      path
    end

    def self.render(session)
      ledger = session.ledger
      handoff = session.handoff || {}
      objects = handoff["objects"] || {}
      status = ledger.status

      out = []
      out << "# 工单 #{WORK_ORDER_ID}｜旧附件物理清理与保全证据演练"
      out << ""
      out << "| 项 | 内容 |"
      out << "| --- | --- |"
      out << "| 题目 | #{QUESTION_ID}（#{TITLE}） |"
      out << "| 演练时间（UTC） | #{ledger.meta["created_at"]} |"
      out << "| 运行环境 | Ruby #{RUBY_VERSION} / Shrine #{Shrine::VERSION::STRING}（仓库 `lib/` 真实代码） |"
      out << "| 演练方式 | 本地 FileSystem 存储 + Shrine 真实删除路径；存储边界全量记账 |"
      out << "| 执行角色 | #{ACTOR_AUTO}；交接后由 #{ACTOR_ONCALL} 读回、核验、重试 |"
      out << "| 工单状态 | `#{status}`"
      out << "| 证据目录 | `drill/reports/`（本文件与 `work-order.json`、`events.jsonl` 同源） |"
      out << ""

      out << "## 1. 一眼看清的顺序"
      out << ""
      out << "本次演练把“记录移除”和“底层删除”拆成带序号的独立事件，工单时间线严格按执行顺序追加："
      out << ""
      out << "1. **记录移除先行**：普通附件 N1 的工单行先删除并写墓碑（`record_removed_committed`）；保全件 H1 先清空关联列并落盘（`record_association_detached`）。"
      out << "2. **再进 Shrine 实际删除路径**：记录提交后调用与 ORM `after_destroy` 相同的 `Attacher#destroy_attached`（`shrine_destroy_entry_invoked`）。"
      out << "3. **底层删除请求入账**：`Attacher#destroy → UploadedFile#delete → Storage#delete`，装饰器记录真实 `storage`、`storage_key` 与解析后的绝对 `requested_path`（`storage_delete_request` / `raw_source_delete_request`）。"
      out << "4. **确认与读回**：N1 首删被安排为“收到请求后暂未确认”；值班员读回目录与保全回执，再按原存储键重试一次并核对完成项。"
      out << ""

      out << "## 2. 演练结论（按对象报告）"
      out << ""
      if session.retry_verification
        session.retry_verification["items"].each do |item|
          badge = case item["completed"]
                  when true then "✅ 已完成"
                  when "protected_intact" then "🛡️ 保全完好"
                  else "⚠️ 待核对"
                  end
          state_text = item["state"] || item["verdict"] || ""
          out << "- **#{item["item"]}**（显示名 `#{item["display_name"]}`）：#{badge} — #{state_text}"
        end
        out << ""
        out << "> 核对结论：#{session.retry_verification["overall_conclusion"].gsub("\n", " ")}"
      else
        out << "- 阶段一已完成：T1 源清理与 H1 保全隔离已执行；N1 首删处于“请求已收到、确认暂缺”的交接状态。"
        out << "- 待 #{ACTOR_ONCALL} 执行 `ruby drill/oncall_reconcile.rb`：读回目录与保全回执 → 按原键重试 → 定稿本工单。"
      end
      out << ""

      out << "## 3. 同名显示名对照（显示名相同 ≠ 同一对象）"
      out << ""
      out << "| 维度 | T1 上传临时文件 | H1 保全中的已存附件 |"
      out << "| --- | --- | --- |"
      t = objects["temp_source"] || {}
      h = objects["held"] || {}
      out << "| 显示名称（metadata.filename） | `#{SAME_DISPLAY}` | `#{SAME_DISPLAY}`（完全相同） |"
      out << "| 角色 | 上传结束待清理的原始源 | 保全期内的已存原件 |"
      out << "| Shrine storage | `#{t["storage"] || "ingest"}` | `#{h["storage"] || "hold"}` |"
      out << "| 存储键（Shrine id） | `#{t["key"] || "—"}` | `#{h["key"] || "—"}` |"
      out << "| 绝对路径 | `#{t["source_path"] || "—"}`（源）／`#{t["path"] || "—"}`（上传副本） | `#{h["path"] || "—"}` |"
      out << "| 保全回执 | 无 | `#{h["receipt"] || "reports/hold-receipt.json"}` / `#{HOLD_ID}` |"
      out << "| 处置结果 | delete_raw 在上传后 `File.unlink` 源路径 | keep_files 令 `destroy?=>false`，门禁再拒删；对象可读、摘要一致 |"
      out << ""

      out << "## 4. 完整工单时间线（事件流）"
      out << ""
      out << "| # | 时间(UTC) | 事件 | 阶段 | 执行方 | 关键对象/键/路径与结果 |"
      out << "| --- | --- | --- | --- | --- | --- |"
      ledger.events.each do |event|
        label = EVENT_LABELS[event["type"]] || event["type"]
        detail = summarize_event(event)
        out << "| #{event["seq"]} | #{event["at"]} | #{label} | #{event["phase"]} | #{event["actor"]} | #{detail} |"
      end
      out << ""

      out << "## 5. 真正请求删除的路径与存储键"
      out << ""
      requests = ledger.deletion_requests
      if requests.empty?
        out << "_（尚无删除边界请求）_"
      else
        out << "| 编号 | 事件 seq | 类型 | storage | 存储键 | 请求删除的绝对路径 | 处置/确认 | 物理结果 |"
        out << "| --- | --- | --- | --- | --- | --- | --- | --- |"
        requests.each_with_index do |event, index|
          dr = format("DR-%03d", index + 1)
          storage = event["storage"] || "—（原始 IO 边界）"
          key = event["storage_key"] || "—"
          path = event["requested_path"]
          dispatch = event["dispatch"] || (event["type"] == "raw_source_delete_request" ? "delete_raw File.unlink" : "—")
          confirmation = event["confirmation"] || (event["confirmed"] == true ? "已确认 unlink" : event["confirmed"] == false ? "未完成" : "—")
          physical = event.key?("physical_deletion") ? event["physical_deletion"].to_s : (event["confirmed"].to_s)
          out << "| #{dr} | #{event["seq"]} | #{event["type"]} | `#{storage}` | `#{key}` | `#{path}` | #{dispatch} / #{confirmation} | #{physical} |"
        end
      end
      out << ""
      out << "机读明细：`drill/reports/deletion-requests.json`；File 边界调用栈追踪：`drill/reports/file-unlink-trace.json`。"
      out << ""

      out << "## 6. 值班员读回目录与保全回执"
      out << ""
      if session.readback
        rb = session.readback
        out << "- 读回时间：#{rb["scanned_at"]}（#{rb["scanned_local"]}）；执行方：#{rb["actor"]}"
        out << "- 目录根：`#{rb["runtime_dir"]}`"
        rb["roots"].each do |name, root|
          out << "  - `#{name}/`：root_exists=#{root["root_exists"]}，文件数=#{root["file_count"]}"
        end
        out << ""
        out << "关键对象读回："
        out << ""
        out << "| 对象 | 存储键 | 存在 | 大小 | sha256 |"
        out << "| --- | --- | --- | --- | --- |"
        rb["targets"].each_value do |target|
          out << "| #{target["role"]}（`#{target["display_name"]}`） | `#{target["key"] || "—"}` | #{target["exists"]} | #{target["size"] || "—"} | `#{(target["sha256"] || "—")[0, 16]}…` |"
        end
        out << ""
      else
        out << "_值班员读回尚未执行（交接阶段）。_"
        out << ""
      end
      if session.hold_checks
        out << "保全回执核验（`drill/reports/hold-receipt-verification.json`）："
        out << ""
        out << "| 回执条目 | 存储键 | 存在 | sha256 一致 | 大小一致 |"
        out << "| --- | --- | --- | --- | --- |"
        session.hold_checks.each do |check|
          out << "| #{check["entry_id"]}（#{check["display_name"]}） | `#{check["storage_key"]}` | #{check["exists"]} | #{check["sha_match"]} | #{check["size_match"]} |"
        end
        out << ""
      else
        out << "保全回执：`drill/reports/hold-receipt.json`（含 `receipt_digest` 与逐条 sha256），等待值班员读回核验。"
        out << ""
      end

      out << "## 7. 按原存储键重试与完成项核对"
      out << ""
      if session.retry_verification
        retry_item = session.retry_verification["items"].find { |i| i["item"].start_with?("N1") }
        if retry_item
          r = retry_item["retry_by_original_key"]
          f = retry_item["first_request"]
          out << "- 原存储键：`#{r["original_key"]}`；重试键：`#{r["retry_key"]}`；键一致：#{r["key_matches_original"]}"
          out << "- 首删：dispatch=`#{f["dispatch"]}`，confirmation=`#{f["confirmation"]}`，首请求物理删除=#{f["physical_deletion_at_first_request"]}"
          out << "- 重试：seq=#{r["request_seq"]}，dispatch=`#{r["dispatch"]}`，confirmation=`#{r["confirmation"]}`，重试时键已缺失且 `FileSystem#delete` 幂等返回=#{r["idempotent_missing_key"]}（File 边界 ENOENT 追踪=#{r["trace_enoent"]}），最终存在=#{r["final_exists"]}，错误=#{r["error"] || "无"}"
          out << "- 读回（重试前）普通附件存在：#{retry_item["readback_before_retry"]["exists"]}"
          out << ""
          out << "**核对判定**：#{retry_item["verdict"]}"
          out << ""
          out << "**已经完成的项**：#{session.retry_verification["which_item_already_completed"]}"
        end
      else
        out << "_重试尚未执行。值班员读回后运行 `ruby drill/oncall_reconcile.rb`，将按 `handoff.json` 中的原存储键重建 `Shrine::UploadedFile` 并调用 `#delete` 重试一次。_"
      end
      out << ""

      out << "## 8. 演练使用的 Shrine 真实路径契约"
      out << ""
      out << "| 环节 | 仓库内真实入口 | 本演练观测点 |"
      out << "| --- | --- | --- |"
      out << "| 上传后源文件清理 | `lib/shrine/plugins/delete_raw.rb:18` 覆盖 `_upload(delete: delete_raw?)`；`lib/shrine.rb:248` 的 ensure 执行 `File.unlink(io.path)` | T1 源路径消失，File 边界追踪到该 unlink 与 `shrine.rb` 帧 |"
      out << "| 保全期解除关联 | `lib/shrine/plugins/keep_files.rb:8` 将 `Attacher#destroy?` 覆盖为 `false`；`lib/shrine/attacher.rb:201` `destroy_attached` 因此不调用 `destroy` | H1 的 attacher `destroy?=false`，存储无删除派发；另有存储层门禁拒删探针 |"
      out << "| 记录移除后的底层删除 | `lib/shrine/plugins/activerecord.rb:48` after_commit(:destroy) → `activerecord_after_destroy` → `destroy_attached`；`lib/shrine/attacher.rb:210` `destroy` → `lib/shrine/uploaded_file.rb:201` `delete` | N1 事件顺序：record_removed → shrine_destroy_entry → storage_delete_request |"
      out << "| 存储键→绝对路径与幂等 | `lib/shrine/storage/file_system.rb:85` `delete(id)` → `path(id)`（含越界防护，`file_system.rb:119`）→ `path.delete`，`Errno::ENOENT` 被吞（`file_system.rb:89`） | 记录每条请求的 key/path；原键重试命中 ENOENT 幂等分支 |"
      out << ""

      out << "## 9. 复现命令"
      out << ""
      out << "```sh"
      out << "# 从仓库根目录（使用 .feedback 冻结依赖，无需外部服务）"
      out << ".feedback/bundle-env exec ruby drill/run_drill.rb       # 编排：T1/H1/N1 首试，产出交接工单"
      out << ".feedback/bundle-env exec ruby drill/oncall_reconcile.rb  # 值班员：读回+保全核验+原键重试+定稿"
      out << ".feedback/bundle-env exec ruby drill/verify_drill.rb    # 独立验收探针（含两种未确认语义）"
      out << "# 或一键顺序执行：sh drill/run_all.sh"
      out << "```"
      out << ""
      out << "演练现场文件保留在 `drill/runtime/`（`source-temp/`、`ingest-store/`、`hold-store/`、`clean-store/`、`records/`），可直接读回目录。"
      out << ""
      out << "---"
      out << "_本工单由 `drill/lib/drill.rb` 依据真实 Shrine 调用边界生成；所有路径、键、摘要均来自实际执行，而非模拟打印。_"
      out << ""

      return out.join("\n")
    end

    def self.summarize_event(event)
      parts = []
      if event["display_name"]
        parts << "显示名=`#{event["display_name"]}`"
      end
      if event["storage_key"]
        parts << "键=`#{event["storage_key"]}`"
      elsif event["key"]
        parts << "键=`#{event["key"]}`"
      end
      if event["requested_path"]
        parts << "路径=`#{event["requested_path"]}`"
      elsif event["path"] && event["type"] != "storage_upload"
        parts << "路径=`#{event["path"]}`"
      end
      case event["type"]
      when "raw_source_delete_request"
        parts << "confirmed=#{event["confirmed"]}；#{event["outcome"]}"
      when "storage_delete_request"
        parts << "dispatch=#{event["dispatch"]}；ack=#{event["confirmation"]}；physical=#{event["physical_deletion"]}"
      when "shrine_destroy_entry_invoked"
        parts << "destroy?=#{event["destroy_predicate"]}；#{event["result"]}"
      when "held_object_readable_after_detach"
        parts << "exists=#{event["exists"]}；内容一致=#{event["content_matches"]}"
      when "hold_gate_control_probe"
        parts << "blocked=#{event["blocked"]}；held_exists=#{event["held_still_exists"]}"
      when "normal_first_delete_unconfirmed"
        parts << "dispatch=#{event["dispatch"]}；ack=#{event["confirmation"]}；error=#{event["error_class"] || "无"}"
      when "oncall_directory_readback"
        parts << "findings=#{JSON.generate(event["findings"])}"
      when "oncall_hold_receipt_read"
        parts << "all_match=#{event["all_match"]}"
      when "oncall_retry_by_original_key"
        parts << "键一致=#{event["key_matches_original"]}；ack=#{event["confirmation"]}；幂等缺失键=#{event["idempotent_missing_key_retry"]}；final_exists=#{event["final_exists"]}"
      when "oncall_reconciliation_completed"
        parts << event["conclusion"]
      when "record_removed_committed", "record_association_detached"
        parts << "记录=#{event["ticket_id"]}；#{event["order_note"]}"
      when "ticket_record_committed"
        parts << "记录=#{event["ticket_id"]} state=#{event["state"]}"
      when "temp_source_created"
        parts << "size=#{event["size"]}"
      when "storage_upload"
        parts << "结果=#{event["result"]}"
      end
      parts.join("；")
    end
  end

  # ---------------------------------------------------------------------------
  # 独立验收探针：在隔离临时目录中完整跑两种“未确认”语义，并对冻结的
  # drill/reports 交付物做存在性与一致性检查，写出 acceptance-receipt.json。
  # ---------------------------------------------------------------------------
  class Verifier
    def self.run!(canonical_reports_dir = nil)
      checks = []
      check = lambda do |id, name, condition, detail|
        checks << { "id" => id, "name" => name, "passed" => !!condition, "detail" => detail.to_s }
      end

      # 直接绑定仓库契约：FileSystem#delete 对缺失键 rescue Errno::ENOENT
      # （lib/shrine/storage/file_system.rb:85-90），因此按原键重试是幂等的。
      contract_root = File.join(ENV["TMPDIR"] || Dir.tmpdir, "drill-fs-contract-#{Process.pid}-#{SecureRandom.hex(3)}")
      FileUtils.mkdir_p(contract_root)
      contract_fs = Drill::ObservedFileSystem.new(contract_root)
      contract_raised = nil
      begin
        contract_fs.delete("missing/key-#{SecureRandom.hex(4)}.dat")
      rescue StandardError => e
        contract_raised = e.class
      end
      contract_obs = contract_fs.delete_observations.last
      check.call(
        "contract:filesystem-delete-missing-idempotent",
        "Shrine FileSystem#delete 对缺失原键幂等返回（ENOENT 被 rescue）",
        contract_raised.nil? && contract_obs.is_a?(Hash) &&
          contract_obs["existed_before_delete"] == false && contract_obs["returned_normally"] == true,
        "raised=#{contract_raised.inspect}；observation=#{JSON.generate(contract_obs)}"
      )

      session_summaries = {}
      [[:ack_loss, "首删已物理执行但确认丢失（主工单语义）"],
       [:deferred, "首删仅登记未执行（排队语义）"]].each do |mode, label|
        base = File.join(ENV["TMPDIR"] || Dir.tmpdir, "drill-verify-#{mode}-#{Process.pid}-#{SecureRandom.hex(3)}")
        FileUtils.mkdir_p(base)
        session = Session.new(base_dir: base, mode: mode)
        session.run_full!

        h = session.handoff
        objects = h["objects"]
        ledger_events = session.ledger.events
        readback = session.readback
        retry_v = session.retry_verification

        # 顺序：记录移除事件的 seq 早于该对象的首个存储删除请求。
        n_record_seq = ledger_events.find { |e| e["type"] == "record_removed_committed" }["seq"]
        n_dr_seq = ledger_events.find { |e| e["type"] == "storage_delete_request" && e["storage_key"] == objects["normal"]["key"] }["seq"]
        check.call("#{mode}:order-record-before-delete", "N1 记录移除早于底层删除请求", n_record_seq < n_dr_seq, "record seq=#{n_record_seq} < delete seq=#{n_dr_seq}")

        # 同名显示名、不同存储身份。
        check.call("#{mode}:same-display-distinct-identity", "T1 与 H1 显示名相同但键/路径不同",
                   objects["temp_source"]["display_name"] == SAME_DISPLAY &&
                   objects["held"]["display_name"] == SAME_DISPLAY &&
                   objects["temp_source"]["key"] != objects["held"]["key"] &&
                   objects["temp_source"]["source_path"] != objects["held"]["path"],
                   "display=#{SAME_DISPLAY}；temp_key=#{objects["temp_source"]["key"]}；held_key=#{objects["held"]["key"]}")

        # delete_raw 源清理真实发生且有边界追踪。
        temp_trace = DeletionTrace.records_for(session.runtime_dir).any? { |r| r["path"] == File.expand_path(objects["temp_source"]["source_path"]) && DeletionTrace.shrine_frame(r) }
        check.call("#{mode}:delete-raw-source-unlinked", "T1 临时源经 delete_raw 路径被 unlink 且追踪到 Shrine 帧",
                   objects["temp_source"]["source_removed"] == true && !File.exist?(objects["temp_source"]["source_path"]) && temp_trace,
                   "source_exists=#{File.exist?(objects["temp_source"]["source_path"])}；trace_with_shrine_frame=#{temp_trace}")

        # H1 保全对象全程物理完好、摘要匹配回执。
        hold_dr = ledger_events.select { |e| e["type"] == "storage_delete_request" && e["storage_key"] == objects["held"]["key"] }
        hold_physical = hold_dr.any? { |e| e["physical_deletion"] == true }
        hold_readback = readback["targets"]["held_object"]
        hold_check = session.hold_checks.first
        hold_read_event = ledger_events.find { |e| e["type"] == "held_object_readable_after_detach" }
        check.call("#{mode}:held-object-protected-readable", "H1 保全对象仍可读、字节内容与摘要一致、无物理删除",
                   File.exist?(objects["held"]["path"]) && hold_readback["sha256"] == objects["held"]["sha256"] &&
                   hold_check["sha_match"] == true && hold_read_event["content_matches"] == true &&
                   !hold_physical &&
                   hold_dr.all? { |e| e["dispatch"] == "blocked_by_hold_gate" },
                   "exists=#{File.exist?(objects["held"]["path"])}；sha_match=#{hold_check["sha_match"]}；content_matches=#{hold_read_event["content_matches"]}；hold_delete_events=#{hold_dr.size}")

        # N1 首删未确认语义与读回/重试核对。
        n_first = objects["normal"]
        n_retry_event = ledger_events.find { |e| e["type"] == "oncall_retry_by_original_key" }
        n_retry_item = retry_v["items"].find { |i| i["item"].start_with?("N1") }
        check.call("#{mode}:retry-uses-original-key", "重试严格使用原存储键",
                   n_retry_event["key_matches_original"] == true && n_retry_event["retry_storage_key"] == objects["normal"]["key"] &&
                   n_retry_item["retry_by_original_key"]["key_matches_original"] == true,
                   "original=#{objects["normal"]["key"]}；retry=#{n_retry_event["retry_storage_key"]}")
        check.call("#{mode}:normal-final-absent", "N1 重试后最终不存在",
                   n_retry_event["final_exists"] == false && !File.exist?(objects["normal"]["path"]),
                   "final_exists=#{n_retry_event["final_exists"]}")

        if mode == :ack_loss
          check.call("#{mode}:ack-loss-reconciliation", "ack_loss：读回证明首请求已物理完成，重试命中 Shrine ENOENT 幂等分支",
                     n_first["dispatch"] == "executed_ack_withheld" && n_first["confirmation"] == "unconfirmed" &&
                     readback["targets"]["normal_object"]["exists"] == false &&
                     n_retry_item["readback_before_retry"]["exists"] == false &&
                     n_retry_event["confirmation"] == "confirmed" &&
                     n_retry_item["retry_by_original_key"]["idempotent_missing_key"] == true &&
                     retry_v["which_item_already_completed"].to_s.include?("N1"),
                     "first_dispatch=#{n_first["dispatch"]}；readback_before_retry_exists=false；retry_idempotent_missing_key=#{n_retry_item["retry_by_original_key"]["idempotent_missing_key"]}；fs_obs=#{JSON.generate(n_retry_item["retry_by_original_key"]["filesystem_observation"])}")
        else
          check.call("#{mode}:deferred-reconciliation", "deferred：读回时对象仍在，重试完成真实删除",
                     n_first["dispatch"] == "queued_not_dispatched" && n_first["confirmation"] == "pending" &&
                     n_first["physical_deletion_at_first_request"] == false &&
                     readback["targets"]["normal_object"]["exists"] == true &&
                     n_retry_event["confirmation"] == "confirmed" &&
                     n_retry_event["physical_deletion"] == true,
                     "first_dispatch=#{n_first["dispatch"]}；readback_before_retry_exists=true；retry_physical=#{n_retry_event["physical_deletion"]}")
        end

        # 产物文件齐全。
        %w[work-order.md work-order.json events.jsonl deletion-requests.json directory-readback.json
           hold-receipt.json hold-receipt-verification.json retry-verification.json handoff.json file-unlink-trace.json].each do |name|
          exists = File.exist?(File.join(session.reports_dir, name))
          check.call("#{mode}:artifact-#{name}", "产物存在：#{name}", exists, File.join(session.reports_dir, name))
        end

        session_summaries[mode] = {
          "label" => label,
          "base_dir" => base,
          "reports_dir" => session.reports_dir,
          "event_count" => ledger_events.size,
          "checks_passed" => checks.count { |c| c["id"].start_with?("#{mode}:") && c["passed"] },
          "checks_total" => checks.count { |c| c["id"].start_with?("#{mode}:") }
        }
      end

      # 对随工作区交付的 canonical drill/reports 做一致性检查（我已实际运行生成）。
      if canonical_reports_dir && Dir.exist?(canonical_reports_dir)
        wo_path = File.join(canonical_reports_dir, "work-order.json")
        md_path = File.join(canonical_reports_dir, "work-order.md")
        if File.exist?(wo_path)
          wo = JSON.parse(File.read(wo_path))
          check.call("canonical:work-order-completed", "交付的工单状态为 completed", wo["status"] == "completed", "status=#{wo["status"]}")
          md = File.exist?(md_path) ? File.read(md_path) : ""
          [WORK_ORDER_ID, SAME_DISPLAY, NORMAL_DISPLAY, "记录移除", "存储键", "保全回执", "按原存储键重试", "DR-001", "keep_files", "delete_raw"].each do |token|
            check.call("canonical:md-token-#{token}", "工单 Markdown 含关键证据词：#{token}", md.include?(token), token)
          end
          dr = JSON.parse(File.read(File.join(canonical_reports_dir, "deletion-requests.json")))
          check.call("canonical:deletion-requests-recorded", "deletion-requests 含真实请求与路径/键",
                     dr["requests"].size >= 3 && dr["requests"].all? { |r| r["requested_path"] && (r["storage_key"] || r["delete_api"]) },
                     "request_count=#{dr["requests"].size}")
          rv_path = File.join(canonical_reports_dir, "retry-verification.json")
          if File.exist?(rv_path)
            rv = JSON.parse(File.read(rv_path))
            check.call("canonical:retry-verification", "retry-verification 给出已完成项判定",
                       rv["which_item_already_completed"].to_s.length > 0 && rv["items"].size == 3,
                       rv["which_item_already_completed"])
          else
            check.call("canonical:retry-verification", "retry-verification.json 存在", false, rv_path)
          end
        end
      end

      overall = checks.all? { |c| c["passed"] }
      receipt = {
        "receipt_type" => "drill-acceptance-receipt/v1",
        "verified_at" => Drill.now_utc,
        "ruby" => RUBY_VERSION,
        "shrine_version" => Shrine::VERSION::STRING,
        "command" => ".feedback/bundle-env exec ruby drill/verify_drill.rb",
        "overall_pass" => overall,
        "checks_total" => checks.size,
        "checks_passed" => checks.count { |c| c["passed"] },
        "sessions" => session_summaries,
        "checks" => checks
      }
      receipt
    end
  end
end
