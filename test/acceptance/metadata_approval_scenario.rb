# frozen_string_literal: true

require "json"
require "stringio"

require "shrine"
require "shrine/storage/memory"

# 验收场景支撑代码（FB-20261208-WORK-58605）
#
# 业务背景：处理服务定期重新提取图像尺寸与其他属性并写回模型；共享预览只允许
# 输出已经过批准的对外快照。验收需要把三个生命周期层次分开观测：
#
#   internal —— 本次提取器实际算出的新属性（ExtractionLog，提取发生时的记录）
#   storage  —— 从模型记录读回的真实保存值（PhotoRecord 列 + file_data JSON）
#   public   —— 共享预览实际输出（PublicPreview 只读取 ApprovalLedger 中已批准版本）
#
# 本文件只做验收编排，不修改 Shrine 库代码；元数据提取、写回与模型列映射全部
# 走仓库内真实契约：Shrine::Plugins::AddMetadata、RefreshMetadata、Model、
# MetadataAttributes 与 Shrine::Storage::Memory。
module MetadataApproval
  FIXTURE_IMAGE = File.expand_path("../fixtures/image.jpg", __dir__)
  FIXTURE_WIDTH = 100
  FIXTURE_HEIGHT = 67
  FIXTURE_COLOR_SPACE = "YCbCr"

  # 第二个属性的分析器在刷新中途不可用（模拟部分失败）。
  class ExtractionInterrupted < RuntimeError; end

  # 提取层的可观测记录：每个提取步骤算出的值在成功/中断时都留痕。
  class ExtractionLog
    Entry = Struct.new(:step, :value, :interrupted, keyword_init: true)

    def initialize
      @entries = []
    end

    def record(step, value = nil, interrupted: false)
      entry = Entry.new(step: step, value: value, interrupted: interrupted)
      @entries << entry
      entry
    end

    def entries
      @entries.dup
    end

    def last_for(step)
      @entries.reverse.find { |entry| entry.step == step }
    end
  end

  # 不依赖第三方图像 gem 的最小 JPEG 读取器：从 SOF 段读取宽高与分量数，
  # 分量数 3 对应 YCbCr（本仓库夹具 test/fixtures/image.jpg 为 100x67 YCbCr）。
  module JpegInspector
    module_function

    def probe(io)
      data = io.read
      io.rewind if io.respond_to?(:rewind)

      unless data.is_a?(String) && data.getbyte(0) == 0xFF && data.getbyte(1) == 0xD8
        raise ExtractionInterrupted, "extracted IO is not a JPEG image"
      end

      position = 2
      width = nil
      height = nil
      components = nil

      while position < data.bytesize - 1
        if data.getbyte(position) != 0xFF
          position += 1
          next
        end

        position += 1
        position += 1 while position < data.bytesize && data.getbyte(position) == 0xFF
        marker = data.getbyte(position)
        position += 1

        break if marker == 0xD9 # EOI
        break if marker == 0xDA # SOS，之后是扫描数据，不再有 SOF

        segment_length = data.byteslice(position, 2)&.unpack1("n")
        break unless segment_length

        if (0xC0..0xCF).include?(marker) && ![0xC4, 0xC8, 0xCC].include?(marker)
          height = data.byteslice(position + 3, 2).unpack1("n")
          width  = data.byteslice(position + 5, 2).unpack1("n")
          components = data.getbyte(position + 7)
          break
        end

        position += segment_length
      end

      color_space =
        case components
        when 1 then "grayscale"
        when 3 then "YCbCr"
        else "unknown"
        end

      { "width" => width, "height" => height, "color_space" => color_space }
    end

    def dimensions(io)
      probe(io).slice("width", "height")
    end

    def color_space(io)
      probe(io)["color_space"]
    end
  end

  # 一份不可变的已批准对外快照。agreed_fields 是本次批准约定可对外的字段集合，
  # attributes 是冻结的值副本；后续刷新或模型变化都不会改写它。
  class ApprovedSnapshot
    attr_reader :key, :version, :agreed_fields, :attributes, :approved_at

    def initialize(key:, version:, agreed_fields:, attributes:, approved_at:)
      @key = key.to_s
      @version = version
      @agreed_fields = agreed_fields.map(&:to_s).freeze
      @attributes = attributes.each_with_object({}) do |(name, value), hash|
        hash[name.to_s] = value
      end.freeze
      @approved_at = approved_at
      validate_complete!
    end

    # 公开投影：只包含本版批准约定的字段。
    def public_attributes
      @attributes.slice(*@agreed_fields)
    end

    def public_payload
      {
        "snapshot_version" => @version,
        "approved_at" => @approved_at,
        "fields" => @agreed_fields.dup,
        "attributes" => public_attributes,
      }
    end

    def complete?
      @agreed_fields.all? { |field| @attributes.key?(field) && !@attributes[field].nil? }
    end

    private

    def validate_complete!
      return if complete?

      missing = @agreed_fields.reject { |field| @attributes.key?(field) && !@attributes[field].nil? }
      raise ArgumentError,
            "approved snapshot #{@key} v#{@version} is incomplete, missing #{missing.inspect}"
    end
  end

  # 批准台账：按业务键追加保存版本，只有显式 approve! 才会产生新的对外快照。
  class ApprovalLedger
    def initialize
      @snapshots = Hash.new { |hash, key| hash[key] = [] }
    end

    def approve!(key:, version:, agreed_fields:, attributes:, approved_at: "2026-12-08T09:30:00+08:00")
      snapshot = ApprovedSnapshot.new(
        key: key,
        version: version,
        agreed_fields: agreed_fields,
        attributes: attributes,
        approved_at: approved_at,
      )
      snapshots_for(key) << snapshot
      snapshot
    end

    def current(key)
      snapshots_for(key).last
    end

    def version(key, number)
      snapshots_for(key)[number - 1]
    end

    def versions(key)
      snapshots_for(key).dup.freeze
    end

    def version_count(key)
      snapshots_for(key).size
    end

    private

    def snapshots_for(key)
      @snapshots[key.to_s]
    end
  end

  # 共享预览的公开读取端：永远只渲染台账中当前已批准的快照，不直接读模型。
  class PublicPreview
    def initialize(ledger)
      @ledger = ledger
    end

    def render(key)
      snapshot = @ledger.current(key)
      raise KeyError, "no approved public snapshot for #{key.inspect}" unless snapshot

      snapshot.public_attributes
    end

    def render_version(key, version)
      snapshot = @ledger.version(key, version)
      raise KeyError, "approved snapshot v#{version} missing for #{key.inspect}" unless snapshot

      snapshot.public_attributes
    end
  end

  # 最小模型记录：等价于 ActiveRecord/Sequel 模型上的 file_data 序列化列与
  # metadata_attributes 映射出的冗余列，全部保存在内存中以便读回核对。
  class PhotoRecord
    COLUMNS = %i[id file_data file_width file_height file_color_profile].freeze

    attr_accessor(*COLUMNS)

    def initialize(attributes = {})
      attributes.each { |name, value| public_send(:"#{name}=", value) }
    end
  end

  # 验收世界：组装真实 Shrine 上传器（model + add_metadata + refresh_metadata +
  # metadata_attributes + Memory 存储）、批准台账、公开预览与提取日志，
  # 并播种一条只含旧核心元数据的已存在附件。
  class World
    attr_reader :shrine_class, :store_storage, :ledger, :preview, :log

    def initialize(color_failing: false)
      @log = ExtractionLog.new
      @ledger = ApprovalLedger.new
      @preview = PublicPreview.new(@ledger)
      @color_failing = color_failing
      build_uploader
      @store_storage = @shrine_class.storages[:store]
    end

    def fixture_bytes
      @fixture_bytes ||= File.binread(FIXTURE_IMAGE)
    end

    # 播种一个“刷新前”的照片模型：存储里是真实夹具字节，file_data 中只有
    # 旧契约时代的核心元数据（filename/size/mime_type），尚无尺寸与色彩属性。
    def seed_photo(key: "photo:58605", record: PhotoRecord.new)
      storage_id = "photos/#{key.gsub(/[^A-Za-z0-9_.-]/, "_")}/image.jpg"
      @store_storage.upload(StringIO.new(fixture_bytes), storage_id)

      legacy_metadata = {
        "filename" => "image.jpg",
        "size" => fixture_bytes.bytesize,
        "mime_type" => "image/jpeg",
      }
      data = { "id" => storage_id, "storage" => "store", "metadata" => legacy_metadata }
      record.file_data = JSON.generate(data)

      attacher = @shrine_class::Attacher.from_model(record, :file)
      [record, attacher, key, storage_id]
    end

    # 模拟验收开始前已经存在、且仍对外获准的 v1 旧快照（约定字段仅核心三项）。
    def approve_legacy_snapshot!(key)
      @ledger.approve!(
        key: key,
        version: 1,
        agreed_fields: %w[filename size mime_type],
        attributes: {
          "filename" => "image.jpg",
          "size" => fixture_bytes.bytesize,
          "mime_type" => "image/jpeg",
        },
        approved_at: "2026-12-07T20:00:00+08:00",
      )
    end

    # 走 Shrine 原生周期刷新契约：全部自定义提取成功后才 set(file) 触发模型写回。
    def refresh!(attacher)
      attacher.refresh_metadata!
    end

    # 从模型的 file_data 列重新构造 UploadedFile，核对真正持久化的元数据。
    def reload_file(record)
      @shrine_class.uploaded_file(record.file_data)
    end

    private

    def build_uploader
      log = @log
      color_failing = @color_failing

      klass = Class.new(Shrine)
      klass.storages[:cache] = Shrine::Storage::Memory.new
      klass.storages[:store] = Shrine::Storage::Memory.new

      klass.class_eval do
        plugin :model
        plugin :add_metadata
        plugin :refresh_metadata
        plugin :metadata_attributes,
               width: :width,
               height: :height,
               color_profile: :color_profile

        # 第一项补齐属性：图像尺寸（一次 JPEG 解析同时得到宽高）。
        add_metadata do |io|
          probe = JpegInspector.probe(io)
          log.record("dimensions", { "width" => probe["width"], "height" => probe["height"] })
          { "width" => probe["width"], "height" => probe["height"] }
        end

        # 第二项补齐属性：色彩空间分析器；可被注入为中途失败。
        add_metadata(:color_profile) do |io|
          if color_failing
            log.record("color_profile", nil, interrupted: true)
            raise ExtractionInterrupted, "color profile analyzer is unavailable"
          end

          value = JpegInspector.color_space(io)
          log.record("color_profile", value)
          value
        end
      end

      @shrine_class = klass
    end
  end

  # 业务侧定期补齐服务的一种常见写回顺序：每个属性提取成功后立即通过
  # Attacher#add_metadata 合并并 set(file) 写回模型（Model + MetadataAttributes
  # 会同步更新 file_data 与冗余列）。第二项失败时，第一项的结果可能已经真实落库，
  # 这正是验收必须“从模型读回真正保存的属性”的原因。
  class MetadataBackfillService
    def initialize(attacher, log:, color_failing: false)
      @attacher = attacher
      @log = log
      @color_failing = color_failing
    end

    def run!
      enrich_dimensions!
      enrich_color_profile!
    end

    private

    def enrich_dimensions!
      probe = @attacher.file.open { |io| JpegInspector.probe(io) }
      @log.record("dimensions", { "width" => probe["width"], "height" => probe["height"] })
      @attacher.add_metadata("width" => probe["width"], "height" => probe["height"])
    end

    def enrich_color_profile!
      if @color_failing
        @log.record("color_profile", nil, interrupted: true)
        raise ExtractionInterrupted, "color profile analyzer failed during backfill"
      end

      value = @attacher.file.open { |io| JpegInspector.color_space(io) }
      @log.record("color_profile", value)
      @attacher.add_metadata("color_profile" => value)
    end
  end
end
