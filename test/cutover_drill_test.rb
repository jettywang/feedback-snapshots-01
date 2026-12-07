require "test_helper"

require "shrine/cutover"

require "digest"
require "json"
require "tmpdir"

describe Shrine::Cutover::Drill do
  let(:workdir) { Dir.mktmpdir("cutover-drill-test") }

  after do
    FileUtils.rm_rf(workdir)
  end

  def run_drill
    Shrine::Cutover::Drill.new(workdir).run
  end

  it "runs the full offline drill with every check passing" do
    report = run_drill

    assert_equal "PASS", report["result"]
    assert report["all_checks_passed"]
    assert_nil report["fatal_error"]

    failed = report["checks"].reject { |check| check["passed"] }
    assert_empty failed.map { |check| check["id"] }

    expected_checks = %w[
      seed-old-fixture
      seed-new-duplicate-fixture
      ledger-approved-row
      ledger-pending-row
      active-old-url-routes-to-legacy
      active-old-open-returns-approved-bytes
      active-old-open-lands-on-old-store
      active-write-storage-key-is-official-target
      active-write-lands-on-new-implementation
      active-write-url-uses-new-prefix
      active-write-integrity-audit
      negative-control-existence-picks-same-key-new-candidate
      switch-state-persisted-paused
      paused-reread-old-content
      paused-reread-old-landing
      paused-reread-saved-content
      paused-reread-saved-landing
      pending-mapping-still-awaiting-confirmation
    ]
    assert_equal expected_checks.sort, report["checks"].map { |check| check["id"] }.sort
  end

  it "places same-key different-content attachments in both stores" do
    run_drill
    key = Shrine::Cutover::Drill::SHARED_KEY
    old_path = File.join(workdir, "old-store", "legacy", key)
    new_path = File.join(workdir, "new-store", "blobs", key)

    assert File.file?(old_path)
    assert File.file?(new_path)
    refute_equal Digest::SHA256.file(old_path).hexdigest,
                 Digest::SHA256.file(new_path).hexdigest
    assert_equal Shrine::Cutover::Drill::OLD_CONTENT.b, File.binread(old_path).b
    assert_equal Shrine::Cutover::Drill::NEW_DUPLICATE_CONTENT.b, File.binread(new_path).b
  end

  it "records open, url and write actions in the JSONL trace" do
    report = run_drill
    kinds = report["actions"].map { |entry| entry["kind"] }

    assert kinds.count("storage.upload") >= 3
    assert kinds.include?("storage.open")
    assert kinds.include?("storage.url")
    assert kinds.include?("drill.read")
    assert kinds.include?("drill.negative_control")
    assert kinds.count("drill.reread") == 2

    uploads = report["actions"].select { |entry| entry["kind"] == "storage.upload" }
    write = uploads.find { |entry| entry["key"] == Shrine::Cutover::Drill::NEW_WRITE_KEY }
    assert_equal "new", write["storage"]
    assert write["landing_path"].include?("/new-store/blobs/")
    assert_equal report["constants"]["new_write_sha256"], write["sha256"]

    old_urls = report["actions"].select do |entry|
      entry["kind"] == "storage.url" && entry["key"] == Shrine::Cutover::Drill::SHARED_KEY &&
        entry["storage"] == "legacy"
    end
    assert_equal 2, old_urls.size # active read + paused reread
    assert old_urls.all? { |entry| entry["url"] == "/legacy/#{Shrine::Cutover::Drill::SHARED_KEY}" }
  end

  it "persists the paused switch and the mapping ledger with one pending mapping" do
    run_drill

    switch = JSON.parse(File.read(File.join(workdir, "switch-state.json")))
    assert_equal "paused", switch["mode"]

    ledger = JSON.parse(File.read(File.join(workdir, "mapping-ledger.json")))["entries"]
    statuses = ledger.map { |entry| entry["status"] }
    assert_includes statuses, "approved"
    assert_includes statuses, "pending_confirmation"
    assert_includes statuses, "write_confirmed"

    pending = ledger.select { |entry| entry["status"] == "pending_confirmation" }
    assert_equal 1, pending.size
    assert_equal Shrine::Cutover::Drill::PENDING_MAPPING_ID, pending.first["id"]
    assert_equal Digest::SHA256.hexdigest(Shrine::Cutover::Drill::NEW_DUPLICATE_CONTENT),
                 pending.first["sha256"]

    approved = ledger.find { |entry| entry["status"] == "approved" }
    assert_equal "legacy", approved["target_storage"]
    assert_equal Digest::SHA256.hexdigest(Shrine::Cutover::Drill::OLD_CONTENT), approved["sha256"]
  end

  it "writes json and markdown reports with the actual records" do
    report = run_drill

    %w[actions.jsonl mapping-ledger.json switch-state.json drill-report.json drill-report.md].each do |name|
      assert File.file?(File.join(workdir, name)), "#{name} missing"
    end

    markdown = File.read(File.join(workdir, "drill-report.md"))
    assert_includes markdown, "/legacy/#{Shrine::Cutover::Drill::SHARED_KEY}"
    assert_includes markdown, "/cutover-v2/#{Shrine::Cutover::Drill::NEW_WRITE_KEY}"
    assert_includes markdown, Shrine::Cutover::Drill::PENDING_MAPPING_ID
    assert_includes markdown, "PASS"

    json_report = JSON.parse(File.read(File.join(workdir, "drill-report.json")))
    assert json_report["all_checks_passed"]
    assert_nil json_report["fatal_error"]
    assert_equal report["actions"].size, json_report["actions"].size
  end

  it "run! raises nothing and returns the passing report" do
    report = Shrine::Cutover::Drill.run!(workdir: workdir)
    assert report["all_checks_passed"]
  end
end
