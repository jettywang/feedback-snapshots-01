require "test_helper"

require "shrine/cutover/mapping_ledger"
require "shrine/plugins/approved_mapping"

describe Shrine::Plugins::ApprovedMapping do
  KEY = "reports/shared-attachment.txt"

  def build_shrine(ledger, &block)
    shrine_class = Class.new(Shrine)
    shrine_class.storages[:store] = Shrine::Storage::Memory.new
    shrine_class.storages[:legacy] = Shrine::Storage::Memory.new
    shrine_class.storages[:store].store[KEY] = "NEW-STORE-BYTES"
    shrine_class.storages[:legacy].store[KEY] = "OLD-APPROVED-BYTES"
    shrine_class.plugin(:approved_mapping, ledger: ledger)
    shrine_class.class_eval(&block) if block
    shrine_class
  end

  def ledger_with(entries)
    Shrine::Cutover::MappingLedger.new(entries)
  end

  it "routes a historical record with store coordinates to the approved legacy storage" do
    ledger = ledger_with([
      { id: "map-1", record_ref: "att-1", source_storage: "store", key: KEY,
        target_storage: "legacy", status: "approved", sha256: nil },
      { id: "map-2", record_ref: "att-1", source_storage: "store", key: KEY,
        target_storage: "store", status: "pending_confirmation" },
    ])
    shrine_class = build_shrine(ledger)
    file = shrine_class.uploaded_file("id" => KEY, "storage" => "store")

    assert_equal "memory://#{KEY}", file.url
    assert file.exists?
    assert_equal "OLD-APPROVED-BYTES", file.read
  end

  it "does not let a pending same-coordinate candidate redirect reads" do
    ledger = ledger_with([
      { id: "map-pending", source_storage: "store", key: KEY,
        target_storage: "legacy", status: "pending_confirmation" },
    ])
    shrine_class = build_shrine(ledger)
    file = shrine_class.uploaded_file("id" => KEY, "storage" => "store")

    assert_equal "memory://#{KEY}", file.url # :store memory url
    assert_equal "NEW-STORE-BYTES", file.read
  end

  it "falls back to normal storage resolution without an approved mapping" do
    ledger = ledger_with([])
    shrine_class = build_shrine(ledger)
    file = shrine_class.uploaded_file("id" => KEY, "storage" => "store")

    assert_equal "NEW-STORE-BYTES", file.read
  end

  it "verifies mapped content against the approved digest" do
    ledger = Shrine::Cutover::MappingLedger.new([
      { id: "map-ok", source_storage: "store", key: KEY, target_storage: "legacy",
        status: "approved", sha256: Digest::SHA256.hexdigest("OLD-APPROVED-BYTES") },
    ])
    entry = ledger.approved_for_coordinates(storage_key: "store", key: KEY)
    assert_equal Digest::SHA256.hexdigest("OLD-APPROVED-BYTES"),
                 ledger.verify_content!(entry, "OLD-APPROVED-BYTES")

    assert_raises Shrine::Cutover::MappingContentMismatch do
      ledger.verify_content!(entry, "NEW-STORE-BYTES")
    end
  end

  describe "contrast with fallback_storage existence ordering" do
    it "serves the primary same-key candidate even when it is the wrong generation" do
      shrine_class = Class.new(Shrine)
      shrine_class.storages[:store] = Shrine::Storage::Memory.new
      shrine_class.storages[:legacy] = Shrine::Storage::Memory.new
      shrine_class.storages[:store].store[KEY] = "NEW-STORE-BYTES"
      shrine_class.storages[:legacy].store[KEY] = "OLD-APPROVED-BYTES"
      shrine_class.plugin(:fallback_storage, store: :legacy)

      historical = shrine_class.uploaded_file("id" => KEY, "storage" => "store")

      assert historical.exists?
      assert_equal "memory://#{KEY}", historical.url
      assert_equal "NEW-STORE-BYTES", historical.read
      refute_equal "OLD-APPROVED-BYTES", historical.read
    end
  end
end
