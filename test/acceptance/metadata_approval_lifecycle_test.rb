# frozen_string_literal: true

require "test_helper"
require_relative "metadata_approval_scenario"

# 验收题 FB-20261208-WORK-58605：
# 定期补齐图像尺寸和其他属性后，核对三层事实——
#   1. 本次提取的新属性（内部提取日志）；
#   2. 从模型读回的真正保存值（file_data 与 metadata_attributes 列）；
#   3. 共享预览实际输出（只来自仍获准的已批准快照台账）。
# 要求：完整刷新与部分失败对照；部分失败不得用中间结果拼出对外交付；
#       只有新批准才能发布完整新快照；旧批准快照始终可单独复查。
describe "元数据刷新与对外字段批准的生命周期" do
  LEGACY_PUBLIC = {
    "filename" => "image.jpg",
    "size" => File.size(MetadataApproval::FIXTURE_IMAGE),
    "mime_type" => "image/jpeg",
  }.freeze

  NEW_AGREED_FIELDS = %w[filename size mime_type width height color_profile].freeze

  describe "一次完整刷新（Shrine 原生 refresh_metadata!）" do
    it "内部算出新尺寸与色彩属性，模型读回完整新值，公开预览仍输出旧批准 v1" do
      world = MetadataApproval::World.new
      record, attacher, key, = world.seed_photo(key: "photo:complete")
      world.approve_legacy_snapshot!(key)

      world.refresh!(attacher)

      # 内部层：本次提取器确实得到了新属性。
      assert_equal(
        { "width" => MetadataApproval::FIXTURE_WIDTH, "height" => MetadataApproval::FIXTURE_HEIGHT },
        world.log.last_for("dimensions").value,
      )
      assert_equal MetadataApproval::FIXTURE_COLOR_SPACE, world.log.last_for("color_profile").value

      # 模型存储层：metadata_attributes 冗余列与 file_data JSON 都已是新值。
      assert_equal MetadataApproval::FIXTURE_WIDTH, record.file_width
      assert_equal MetadataApproval::FIXTURE_HEIGHT, record.file_height
      assert_equal MetadataApproval::FIXTURE_COLOR_SPACE, record.file_color_profile

      saved_file = world.reload_file(record)
      assert_equal MetadataApproval::FIXTURE_WIDTH, saved_file.metadata["width"]
      assert_equal MetadataApproval::FIXTURE_HEIGHT, saved_file.metadata["height"]
      assert_equal MetadataApproval::FIXTURE_COLOR_SPACE, saved_file.metadata["color_profile"]
      assert_equal "image/jpeg", saved_file.metadata["mime_type"]

      # 公开层：批准台账没有新批准，共享预览必须保持旧约定字段与旧值。
      assert_equal LEGACY_PUBLIC, world.preview.render(key)
      assert_equal %w[filename size mime_type], world.ledger.current(key).agreed_fields
      assert_equal 1, world.ledger.version_count(key)
      refute_includes world.preview.render(key).keys, "width"
      refute_includes world.preview.render(key).keys, "color_profile"
    end
  end

  describe "一次部分失败（原生 refresh_metadata! 第二项提取中断）" do
    it "异常向上抛出且模型保持上一次成功写入的状态，公开端仍按 v1 批准输出" do
      world = MetadataApproval::World.new(color_failing: true)
      record, attacher, key, = world.seed_photo(key: "photo:atomic-partial")
      world.approve_legacy_snapshot!(key)

      error = assert_raises(MetadataApproval::ExtractionInterrupted) do
        world.refresh!(attacher)
      end
      assert_match(/color profile analyzer/i, error.message)

      # 内部层：第一项（宽高）在中断前已经计算完成。
      assert_equal(
        { "width" => MetadataApproval::FIXTURE_WIDTH, "height" => MetadataApproval::FIXTURE_HEIGHT },
        world.log.last_for("dimensions").value,
      )
      interrupted_entry = world.log.last_for("color_profile")
      assert interrupted_entry.interrupted
      assert_nil interrupted_entry.value

      # 模型存储层：原生刷新在整批提取成功后才 set(file) 写回，
      # 因此失败后从模型读回的仍是刷新前的真实保存状态。
      assert_nil record.file_width
      assert_nil record.file_height
      assert_nil record.file_color_profile

      saved_file = world.reload_file(record)
      assert_equal "image.jpg", saved_file.metadata["filename"]
      refute_includes saved_file.metadata.keys, "width"
      refute_includes saved_file.metadata.keys, "height"
      refute_includes saved_file.metadata.keys, "color_profile"

      # 公开层：旧批准快照不受中间提取结果影响。
      assert_equal LEGACY_PUBLIC, world.preview.render(key)
      assert_equal 1, world.ledger.version_count(key)
    end
  end

  describe "逐项落库的补齐服务（第一项已保存、第二项中断）" do
    it "从模型读回只见真实持久化的宽高；部分新数据不得进入公开预览" do
      world = MetadataApproval::World.new
      record, attacher, key, = world.seed_photo(key: "photo:backfill-partial")
      world.approve_legacy_snapshot!(key)

      service = MetadataApproval::MetadataBackfillService.new(attacher, log: world.log, color_failing: true)
      error = assert_raises(MetadataApproval::ExtractionInterrupted) { service.run! }
      assert_match(/color profile analyzer/i, error.message)

      # 内部层：第一项尺寸已算出并进入写回流程。
      assert_equal(
        { "width" => MetadataApproval::FIXTURE_WIDTH, "height" => MetadataApproval::FIXTURE_HEIGHT },
        world.log.last_for("dimensions").value,
      )

      # 模型存储层：第一项通过 Attacher#add_metadata -> set -> Model 写回真实落库，
      # 第二项从未完成，因此色彩列与 metadata 中都不存在。
      assert_equal MetadataApproval::FIXTURE_WIDTH, record.file_width
      assert_equal MetadataApproval::FIXTURE_HEIGHT, record.file_height
      assert_nil record.file_color_profile

      saved_file = world.reload_file(record)
      assert_equal MetadataApproval::FIXTURE_WIDTH, saved_file.metadata["width"]
      assert_equal MetadataApproval::FIXTURE_HEIGHT, saved_file.metadata["height"]
      refute_includes saved_file.metadata.keys, "color_profile"

      # 公开层：即使模型内部已有部分新值，公开端仍只输出旧批准 v1。
      assert_equal LEGACY_PUBLIC, world.preview.render(key)
      assert_equal 1, world.ledger.version_count(key)
    end
  end

  describe "新批准发布与旧快照复查" do
    it "完整刷新后经显式新批准才公开完整 v2；v1 始终可单独复查且不可被改写" do
      world = MetadataApproval::World.new
      complete_record, complete_attacher, complete_key, = world.seed_photo(key: "photo:complete")
      world.approve_legacy_snapshot!(complete_key)
      world.refresh!(complete_attacher)

      # 另一张照片走逐项补齐并部分失败：它的台账只应有 v1。
      partial_record, partial_attacher, partial_key, = world.seed_photo(key: "photo:partial")
      world.approve_legacy_snapshot!(partial_key)
      partial_service = MetadataApproval::MetadataBackfillService.new(partial_attacher, log: world.log, color_failing: true)
      assert_raises(MetadataApproval::ExtractionInterrupted) { partial_service.run! }

      # 新批准之前，完整照片的公开端仍是旧 v1。
      assert_equal LEGACY_PUBLIC, world.preview.render(complete_key)

      # 新批准必须基于模型中真正保存的完整数据，并携带扩大后的约定字段集。
      saved_metadata = world.reload_file(complete_record).metadata
      new_attributes = saved_metadata.slice(*NEW_AGREED_FIELDS)
      v2 = world.ledger.approve!(
        key: complete_key,
        version: 2,
        agreed_fields: NEW_AGREED_FIELDS,
        attributes: new_attributes,
        approved_at: "2026-12-08T09:30:00+08:00",
      )
      assert v2.complete?

      # 公开端此刻才输出完整的新快照。
      public_v2 = world.preview.render(complete_key)
      assert_equal NEW_AGREED_FIELDS, public_v2.keys
      assert_equal MetadataApproval::FIXTURE_WIDTH, public_v2["width"]
      assert_equal MetadataApproval::FIXTURE_HEIGHT, public_v2["height"]
      assert_equal MetadataApproval::FIXTURE_COLOR_SPACE, public_v2["color_profile"]
      assert_equal "image/jpeg", public_v2["mime_type"]

      # 旧批准 v1 仍可按版本单独复查，字段集合与值保持原样。
      old_public = world.preview.render_version(complete_key, 1)
      assert_equal LEGACY_PUBLIC, old_public
      assert_equal %w[filename size mime_type], world.ledger.version(complete_key, 1).agreed_fields
      assert_equal 2, world.ledger.current(complete_key).version

      # 快照是冻结副本：后续任何提取/模型变化都无法改写已批准输出。
      assert_raises(FrozenError) { v2.attributes["width"] = 999 }
      mutated_projection = world.preview.render(complete_key)
      mutated_projection["width"] = 999
      assert_equal MetadataApproval::FIXTURE_WIDTH, world.preview.render(complete_key)["width"]

      # 部分失败的照片没有获得新批准，公开端停留在 v1，且台账版本独立。
      assert_equal LEGACY_PUBLIC, world.preview.render(partial_key)
      assert_equal 1, world.ledger.version_count(partial_key)
      assert_equal 2, world.ledger.version_count(complete_key)
    end
  end
end
