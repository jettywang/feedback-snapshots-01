require "test_helper"

require "shrine/storage/cutover_file_system"
require "shrine/storage/linter"

require "digest"
require "tmpdir"

describe Shrine::Storage::CutoverFileSystem do
  before do
    @root = Dir.mktmpdir("cutover-fs")
    @storage = Shrine::Storage::CutoverFileSystem.new(@root)
  end

  after do
    FileUtils.rm_rf(@root)
  end

  it "passes the Shrine storage linter" do
    assert Shrine::Storage::Linter.new(@storage).call
  end

  it "uploads, opens and reads bytes round-tripping" do
    content = "new-storage bytes\n中文内容\n"
    @storage.upload(StringIO.new(content), "reports/note.txt")

    assert @storage.exists?("reports/note.txt")
    opened = @storage.open("reports/note.txt")
    assert_equal content.b, opened.read.b
    opened.close
  end

  it "lays objects under blobs/<key> and uses a distinct URL prefix" do
    @storage.upload(StringIO.new("x"), "reports/note.txt")

    assert_equal File.join(@root, "blobs", "reports", "note.txt"),
                 @storage.path("reports/note.txt").to_s
    assert_equal "/cutover-v2/reports/note.txt", @storage.url("reports/note.txt")
    assert_equal "https://cdn.example.test/cutover-v2/reports/note.txt",
                 @storage.url("reports/note.txt", host: "https://cdn.example.test")
  end

  it "records a sha256 and size audit entry for each write" do
    content = "audit-me"
    record = @storage.upload(StringIO.new(content), "reports/audit.txt")

    assert_equal Digest::SHA256.hexdigest(content), record["sha256"]
    assert_equal content.bytesize, record["size"]
    assert_equal "cutover_file_system_v2", record["implementation"]

    audit = @storage.audit_for("reports/audit.txt")
    assert_equal record["sha256"], audit["sha256"]
    assert File.file?(File.join(@root, "_cutover", "audit.jsonl"))

    reloaded = Shrine::Storage::CutoverFileSystem.new(@root)
    assert_equal record["sha256"], reloaded.audit_for("reports/audit.txt")["sha256"]
  end

  it "raises Shrine::FileNotFound when opening a missing key" do
    assert_raises Shrine::FileNotFound do
      @storage.open("missing.txt")
    end
    refute @storage.exists?("missing.txt")
  end

  it "deletes objects and tolerates deleting missing keys" do
    @storage.upload(StringIO.new("x"), "reports/gone.txt")
    @storage.delete("reports/gone.txt")
    refute @storage.exists?("reports/gone.txt")
    @storage.delete("reports/gone.txt")
  end

  it "refuses keys that resolve outside the blob root" do
    assert_raises Shrine::Error do
      @storage.path("../../escape.txt")
    end
    assert_raises Shrine::Error do
      @storage.upload(StringIO.new("x"), "../../escape.txt")
    end
    refute File.exist?(File.join(File.dirname(@root), "escape.txt"))
  end
end
