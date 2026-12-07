# frozen_string_literal: true

# The prepared `.feedback` bundle pins minitest/mocha/Shrine dependencies but
# omits Rack, while the task machine has Rack and Rack::Test as system gems.
# Make their lib directories visible when the direct require fails, so this
# file also runs through the baseline-style `.feedback/bundle-env exec`
# command. In a normal Shrine development bundle Rack is already available.
begin
  require "rack/test"
rescue LoadError
  Dir.glob("/opt/homebrew/lib/ruby/gems/*/gems/rack-*/lib").each { |lib| $LOAD_PATH.unshift(lib) }
  Dir.glob("/opt/homebrew/lib/ruby/gems/*/gems/rack-test-*/lib").each { |lib| $LOAD_PATH.unshift(lib) }
  require "rack/test"
end

require "test_helper"
require "shrine/plugins/preview_range"
require "shrine/plugins/download_endpoint"
require "shrine/storage/file_system"
require "digest"
require "tmpdir"
require "fileutils"
require "forwardable"

class PreviewRangeTestSpyIO
  extend Forwardable

  def initialize(io, events)
    @io = io
    @events = events
    @events << [:open]
  end

  def_delegators :@io, :closed?, :size, :eof?

  def read(maxlen = nil)
    offset = @io.respond_to?(:pos) ? @io.pos : nil
    data = maxlen ? @io.read(maxlen) : @io.read
    @events << [:read, offset, maxlen, data&.bytesize]
    data
  end

  def close
    @events << [:close]
    @io.close
  end
end

class PreviewRangeTestStorage < Shrine::Storage::FileSystem
  attr_reader :events

  def initialize(directory)
    @events = []
    super(directory, clean: false)
  end

  def open(id, **options)
    PreviewRangeTestSpyIO.new(super(id, **options), @events)
  end
end

describe Shrine::Plugins::PreviewRange do
  BLOCK_SIZE = 16

  def rack_env(path_info, query_string = "")
    {
      "REQUEST_METHOD"  => "GET",
      "PATH_INFO"       => path_info,
      "QUERY_STRING"    => query_string,
      "SERVER_NAME"     => "test.example",
      "SERVER_PORT"     => "80",
      "SCRIPT_NAME"     => "",
      "rack.version"    => Rack::VERSION,
      "rack.input"      => StringIO.new(""),
      "rack.errors"     => $stderr,
      "rack.url_scheme" => "http",
    }
  end

  def build_material
    text = +"客服预览说明：这是一段包含多字节中文的附件开头。" * 6
    text << "TAIL-MARKER-"
    text << "后续不应出现在预览中的完整内容。" * 6
    text.force_encoding(Encoding::UTF_8)
    text.b
  end

  before do
    @tmpdir   = Dir.mktmpdir("shrine-preview-range-")
    @storage  = PreviewRangeTestStorage.new(@tmpdir)
    @shrine   = Class.new(Shrine)
    @shrine.storages[:store] = @storage
    @shrine.plugin :preview_range, chunk_size: BLOCK_SIZE
    @shrine.plugin :download_endpoint, secret_key: "test-full-download-secret",
                                       prefix: "download", disposition: "inline"
    @uploader = @shrine.new(:store)

    @source       = build_material
    @range_start  = 12 # character boundary inside the Chinese opening, off the 16-byte grid
    @range_end    = @range_start + 130
    @slice       = @source.byteslice(@range_start..@range_end)

    @uploaded_file = @uploader.upload(
      StringIO.new(@source),
      location: "notes/customer-note.txt",
    )

    @audit   = Shrine::PreviewAuditLog.new
    @grants  = Shrine::PreviewGrantRegistry.new
    @endpoint = @shrine.preview_range_endpoint(
      authorizer: @grants.method(:resolve_request),
      audit_log:  @audit,
      chunk_size: BLOCK_SIZE,
    )
    @grant = @grants.issue(
      @uploaded_file,
      start_offset: @range_start,
      end_offset: @range_end,
      ticket: "TICKET-TEST-1",
      granted_by: "test-approval",
    )
  end

  after do
    FileUtils.rm_rf(@tmpdir)
  end

  it "registers the plugin and configures the endpoint" do
    assert_equal Shrine::Plugins::PreviewRange, Shrine::Plugins.load_plugin(:preview_range)
    assert_instance_of Shrine::PreviewRangeEndpoint, @endpoint
    assert_equal BLOCK_SIZE, @shrine.opts[:preview_range][:chunk_size]
  end

  it "lets per-endpoint options override plugin defaults" do
    custom = @shrine.preview_range_endpoint(
      authorizer: @grants.method(:resolve_request),
      chunk_size: 7,
    )
    assert_equal 7, custom.instance_variable_get(:@chunk_size)
    assert_equal BLOCK_SIZE, @endpoint.instance_variable_get(:@chunk_size)
  end

  it "validates and resolves the approved interval against the file size" do
    interval = Shrine::PreviewByteRange.resolve(2..5, file_size: 10)
    assert_equal 2, interval.begin_offset
    assert_equal 5, interval.end_offset
    assert_equal 4, interval.length

    assert_raises(Shrine::PreviewByteRange::InvalidRange) do
      Shrine::PreviewByteRange.resolve(0..10, file_size: 10)
    end
    assert_raises(Shrine::PreviewByteRange::InvalidRange) do
      Shrine::PreviewByteRange.new(-1, 3)
    end
    assert_raises(Shrine::PreviewByteRange::InvalidRange) do
      Shrine::PreviewByteRange.new(9, 3)
    end
  end

  it "serves exactly the approved multibyte interval across misaligned blocks" do
    status, headers, body = @endpoint.call(rack_env("/preview", "grant=#{@grant.token}"))

    assert_equal 206, status
    assert_equal "bytes #{@range_start}-#{@range_end}/#{@source.bytesize}", headers["Content-Range"]
    assert_equal @slice.bytesize.to_s, headers["Content-Length"]
    assert_equal "text/plain", headers["Content-Type"]
    assert_includes headers["Content-Disposition"], 'filename="customer-note.txt"'
    assert_equal "none", headers["Accept-Ranges"]
    assert_equal @grant.id, headers["X-Preview-Grant-Id"]

    chunks = []
    body.each { |chunk| chunks << chunk }
    body.close
    delivered = chunks.join

    assert_equal @slice.b, delivered.b
    assert_equal @slice.bytesize, delivered.bytesize
    assert chunks.size >= 3, "expected cross-block delivery, got #{chunks.size} chunks"
    assert_equal true, body.finished?
    assert_equal true, body.closed?

    decisions = @audit.for("preview_block_read").map { |event| event[:decision] }
    assert_includes decisions, "sliced"
    assert_includes decisions, "whole"
    assert_equal @slice.bytesize,
                 @audit.for("preview_chunk_yielded").sum { |event| event[:bytes] }

    open_events = @storage.events.select { |event| event == [:open] }
    close_events = @storage.events.select { |event| event.first == :close }
    assert_equal 1, open_events.size
    assert_equal 1, close_events.size
    assert_equal false, @uploaded_file.opened?
  end

  it "is compatible with Rack::Test and Rack::Lint" do
    session = Rack::Test::Session.new(Rack::Lint.new(@endpoint))
    response = session.get("/preview?grant=#{@grant.token}")

    assert_equal 206, response.status
    assert_equal "bytes #{@range_start}-#{@range_end}/#{@source.bytesize}",
                 response.headers["Content-Range"]
    assert_equal @slice.b, response.body.b
  end

  it "closes the underlying stream when consumption finishes" do
    _, _, body = @endpoint.call(rack_env("/preview", "grant=#{@grant.token}"))
    body.each { |_chunk| }
    body.close

    assert_includes @storage.events, [:close]
    close_event = @audit.for("preview_stream_closed").last
    assert_equal true, close_event[:completed]
    assert_equal true, close_event[:underlying_closed]
    assert_equal @slice.bytesize, close_event[:delivered_bytes]
  end

  it "records an early consumption as incomplete but still closes the stream" do
    _, headers, body = @endpoint.call(rack_env("/preview", "grant=#{@grant.token}"))
    assert_equal "bytes #{@range_start}-#{@range_end}/#{@source.bytesize}",
                 headers["Content-Range"]

    delivered = String.new
    body.each do |chunk|
      delivered << chunk
      break
    end
    body.close

    assert delivered.bytesize > 0
    assert delivered.bytesize < @slice.bytesize
    assert @slice.start_with?(delivered.b)
    assert_equal false, body.finished?
    assert_equal true, body.closed?

    close_event = @audit.for("preview_stream_closed").last
    assert_equal false, close_event[:completed]
    assert_equal 1, close_event[:chunk_count]
    assert_equal true, close_event[:underlying_closed]
    assert_includes @storage.events, [:close]
  end

  it "rejects an unknown grant with 403 and never opens the file" do
    status, headers, body = @endpoint.call(rack_env("/preview", "grant=unknown"))
    text = body.each.map { |part| part }.join

    assert_equal 403, status
    assert_includes text, "authorization"
    assert_equal [], @storage.events
    denial = @audit.for("preview_denied").last
    assert_equal "missing_or_invalid_grant", denial[:reason]
  end

  it "rejects an expired grant" do
    expired = @grants.issue(
      @uploaded_file,
      start_offset: @range_start,
      end_offset: @range_end,
      expires_at: Time.now.utc - 3600,
    )
    status, _, body = @endpoint.call(rack_env("/preview", "grant=#{expired.token}"))
    assert_equal 403, status
    assert_includes body.each.map(&:to_s).join, "expired"
    assert_equal [], @storage.events
  end

  it "returns 416 and opens no stream when the approved range exceeds the file size" do
    oversize = @grants.issue(
      @uploaded_file,
      start_offset: 0,
      end_offset: @source.bytesize + 100,
    )
    status, _, body = @endpoint.call(rack_env("/preview", "grant=#{oversize.token}"))
    assert_equal 416, status
    assert_equal [], @storage.events
    assert_equal "range_not_satisfiable", @audit.for("preview_denied").last[:reason]
  end

  it "returns 405 for non-GET requests" do
    env = rack_env("/preview")
    env["REQUEST_METHOD"] = "POST"
    status, headers, _ = @endpoint.call(env)
    assert_equal 405, status
    assert_equal "GET", headers["Allow"]
  end

  it "writes the audit trail as JSON Lines" do
    _, _, body = @endpoint.call(rack_env("/preview", "grant=#{@grant.token}"))
    body.each { |_chunk| }
    body.close

    path = File.join(@tmpdir, "audit.jsonl")
    @audit.write_jsonl(path)
    events = File.readlines(path).map { |line| JSON.parse(line) }

    assert events.size >= 5
    assert_equal events.map { |event| event["seq"] }, (1..events.size).to_a
    assert_includes events.map { |event| event["event"] }, "preview_authorized"
    assert_includes events.map { |event| event["event"] }, "preview_block_read"
    assert_includes events.map { |event| event["event"] }, "preview_chunk_yielded"
    assert_includes events.map { |event| event["event"] }, "preview_stream_closed"
    authorized = events.find { |event| event["event"] == "preview_authorized" }
    assert_equal [@range_start, @range_end], [authorized["range"]["begin"], authorized["range"]["end"]]
  end

  it "keeps full downloads on the existing signed download authorization" do
    signed_url = @uploaded_file.download_url(expires_in: 3600)
    uri = URI.parse(signed_url)
    serialized = uri.path.sub(%r{\A/download/}, "")

    forged_status, _, forged_body = @shrine.download_endpoint.call(
      rack_env("/#{serialized}", "signature=forged&expires_at=#{Time.now.to_i + 3600}")
    )
    assert_equal 403, forged_status
    assert_equal [], @storage.events

    ok_status, ok_headers, ok_body = @shrine.download_endpoint.call(
      rack_env("/#{serialized}", uri.query)
    )
    bytes = []
    ok_body.each { |chunk| bytes << chunk }
    ok_body.close if ok_body.respond_to?(:close)

    assert_equal 200, ok_status
    assert_equal @source.bytesize.to_s, ok_headers["Content-Length"]
    assert_nil ok_headers["Content-Range"]
    assert_equal @source.b, bytes.join.b
    assert_includes @storage.events, [:close]
  end
end
