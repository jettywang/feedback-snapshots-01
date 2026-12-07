# frozen_string_literal: true

# Deterministic acceptance scenario for the auditable Shrine preview range
# restriction (task FB-20261208-WORK-58604).
#
# It exercises the exact flow described in the task:
#   1. a local FileSystem-backed Shrine attachment whose material contains
#      multibyte (UTF-8 Chinese) text;
#   2. a preview approval bound to that local file and one byte interval whose
#      edges cut the fixed 16-byte read blocks (misaligned geometry);
#   3. one full cross-block preview consumption, recording response headers,
#      the exact raw bytes returned and stream closure;
#   4. a second preview consumption that stops after the first delivered chunk
#      and is then closed early, with closure recorded;
#   5. the existing separately-authorized full download (signed
#      download_endpoint URL): an unauthorized forged request must be rejected
#      before any body/stream is opened, while a valid signature still returns
#      the whole file.
#
# Outputs evidence under evidence/preview-range/ (report.json, SUMMARY.md,
# audit-log.jsonl and the retrieved raw byte artifacts) and exits non-zero if
# any check fails.
#
# Simplest run (system Ruby has Rack; the script bootstraps content_disposition
# from the prepared .feedback vendor and Rack from the system gem paths):
#   ruby -Ilib test/acceptance/preview_range_acceptance.rb
#
# Equivalent frozen-environment run:
#   RUBYLIB="/opt/homebrew/lib/ruby/gems/4.0.0/gems/rack-3.2.8/lib" \
#     .feedback/bundle-env exec ruby -Ilib test/acceptance/preview_range_acceptance.rb

require "json"
require "digest"
require "stringio"
require "fileutils"
require "forwardable"
require "tmpdir"

REPO_ROOT    = File.expand_path("../..", __dir__)
EVIDENCE_DIR = File.join(REPO_ROOT, "evidence", "preview-range")
BLOCK_SIZE  = 16
FULL_DOWNLOAD_SECRET = "acceptance-full-download-secret-58604"

# The frozen `.feedback` bundle pins the Shrine test dependencies but does not
# include Rack; the machine's system Ruby has Rack. Likewise
# `content_disposition` (a Shrine runtime dependency used by the existing
# download endpoint) is vendored under `.feedback/vendor`. Make both loadable
# whether the script is started with plain `ruby` or via `.feedback/bundle-env`.
def ensure_gem_lib(gem_file, *lib_globs)
  return if require gem_file
rescue LoadError
  lib_dir = lib_globs
            .flat_map { |pattern| Dir.glob(pattern) }
            .find { |dir| File.file?(File.join(dir, "#{gem_file}.rb")) }
  raise if lib_dir.nil?
  $LOAD_PATH.unshift(lib_dir)
  require gem_file
end

ensure_gem_lib "rack",
                "/opt/homebrew/lib/ruby/gems/*/gems/rack-*/lib",
                File.expand_path("~/.local/share/gem/ruby/*/gems/rack-*/lib")
ensure_gem_lib "content_disposition",
                File.join(REPO_ROOT, ".feedback/vendor/ruby/*/gems/content_disposition-*/lib")

require "shrine"
require "shrine/storage/file_system"
require "shrine/plugins/preview_range"
require "shrine/plugins/download_endpoint"

FileUtils.mkdir_p(EVIDENCE_DIR)

# --- Minimal assertion collector -------------------------------------------------

class CheckList
  attr_reader :results

  def initialize
    @results = []
    @passed  = 0
    @failed  = 0
  end

  def check(name, condition, detail = nil)
    ok = !!condition
    @passed += 1 if ok
    @failed += 1 unless ok
    @results << { name: name, passed: ok, detail: detail.nil? ? nil : detail.to_s }
    puts "#{ok ? "PASS" : "FAIL"}  #{name}#{detail ? " -- #{detail}" : ""}"
    ok
  end

  def all_passed?
    @failed.zero?
  end
end

checks = CheckList.new

# --- Independent IO instrumentation ----------------------------------------------
# Wraps the real File returned by FileSystem#open so the scenario can prove,
# independently of the body's own bookkeeping, which blocks were read and that
# the underlying stream was closed.

class IORecorder
  attr_reader :opens, :reads, :closes, :ios

  def initialize
    @opens  = 0
    @reads  = []
    @closes = 0
    @ios    = []
    @mutex  = Mutex.new
  end

  def record_open(io)
    @mutex.synchronize { @opens += 1; @ios << io }
  end

  def record_read(offset, requested, returned)
    @mutex.synchronize do
      @reads << { offset: offset, requested: requested, returned: returned }
    end
  end

  def record_close
    @mutex.synchronize { @closes += 1 }
  end

  def last_io_closed
    @ios.last ? @ios.last.closed? : nil
  end

  def summary
    { opens: opens, reads: reads, closes: closes,
      last_io_closed: ios.last ? ios.last.closed? : nil }
  end
end

class TrackingFile
  extend Forwardable

  def initialize(io, recorder)
    @io = io
    @recorder = recorder
    recorder.record_open(self)
  end

  def_delegators :@io, :closed?, :size, :eof?

  def read(maxlen = nil)
    offset = @io.respond_to?(:pos) ? @io.pos : nil
    data = maxlen ? @io.read(maxlen) : @io.read
    @recorder.record_read(offset, maxlen, data&.bytesize)
    data
  end

  def close
    @recorder.record_close
    @io.close
  end
end

class TrackingFileSystem < Shrine::Storage::FileSystem
  attr_accessor :recorder

  def initialize(directory, recorder)
    @recorder = recorder
    super(directory, clean: false)
  end

  def open(id, **options)
    TrackingFile.new(super(id, **options), @recorder)
  end
end

# --- Fixture material: multibyte Chinese text with a designed opening notice ----

material = +<<~TEXT
  SHRINE SUPPORT ATTACHMENT — CASE 58604 / FB-20261208-WORK-58604
  附件开头说明（客服预览授权范围）：
  本附件是用户反馈项目的演示资料，正文包含多字节中文文本与 English markers。
  客服仅可通过预览入口查看本段开头说明，交付字节严格等于批准的区间。
  读取块固定为十六字节，块边界与授权区间不对齐时，Rack 正文仍须逐字节精确。
  完整内容包含后续章节与原始记录，须走已有单独授权的全量下载并另行审批。
  [OPENING-NOTICE-END]
  第二段为补充资料，不应出现在客服预览中：#{("反馈记录保留原始字节，跨块读取不得泄漏区间外内容。" * 4)}
  第三段：#{("审计要求记录响应头、取回原字节与流关闭情况，任何提前结束都必须关闭流。" * 4)}
TEXT

material.force_encoding(Encoding::UTF_8)
source_bytes = material.b

# The approved interval is the opening explanation, from the first byte of the
# phrase that names the preview scope through the end of the sentence that
# states the full download needs separate approval. Both edges land on UTF-8
# character boundaries but off the 16-byte read-block grid.
range_start = source_bytes.index("客服预览授权范围".b)
range_end_phrase = "须走已有单独授权的全量下载并另行审批。".b
range_end = source_bytes.index(range_end_phrase) + range_end_phrase.bytesize - 1

expected_slice = source_bytes.byteslice(range_start..range_end)
range_length   = expected_slice.bytesize
blocks_touched = (range_end / BLOCK_SIZE) - (range_start / BLOCK_SIZE) + 1
misaligned = (range_start % BLOCK_SIZE != 0) || ((range_end + 1) % BLOCK_SIZE != 0)

puts "=" * 78
puts "Fixture bytesize=#{source_bytes.bytesize} sha256=#{Digest::SHA256.hexdigest(source_bytes)}"
puts "Approved interval: bytes #{range_start}..#{range_end} (length=#{range_length})"
puts "Block size=#{BLOCK_SIZE}; start%#{BLOCK_SIZE}=#{range_start % BLOCK_SIZE}; " \
     "(end+1)%#{BLOCK_SIZE}=#{(range_end + 1) % BLOCK_SIZE}; blocks touched=#{blocks_touched}"
puts "Misaligned edges=#{misaligned}; slice valid UTF-8=#{expected_slice.dup.force_encoding(Encoding::UTF_8).valid_encoding?}"
puts "=" * 78

checks.check("fixture contains multibyte UTF-8 text",
             material.include?("附件开头说明") && source_bytes.bytes.any? { |b| b > 127 })
checks.check("approved interval crosses multiple read blocks", blocks_touched >= 3,
             "blocks_touched=#{blocks_touched}")
checks.check("read-block boundaries are misaligned with the allowed interval", misaligned,
             "start_mod=#{range_start % BLOCK_SIZE}, end_next_mod=#{(range_end + 1) % BLOCK_SIZE}")
checks.check("approved slice is the opening explanation and is valid UTF-8",
             expected_slice.dup.force_encoding(Encoding::UTF_8).valid_encoding? &&
               expected_slice.include?("客服预览授权范围".b) &&
               expected_slice.include?("另行审批。".b))

# --- Wire Shrine with a local FileSystem storage + both entries -------------------

storage_dir = File.join(ENV["TMPDIR"] || Dir.tmpdir, "shrine-preview-58604-#{Process.pid}")
FileUtils.mkdir_p(storage_dir)
main_recorder = IORecorder.new
storage = TrackingFileSystem.new(storage_dir, main_recorder)

shrine_class = Class.new(Shrine)
shrine_class.storages[:store] = storage
shrine_class.plugin :preview_range, chunk_size: BLOCK_SIZE
shrine_class.plugin :download_endpoint, secret_key: FULL_DOWNLOAD_SECRET,
                                        prefix: "download", disposition: "inline"

uploader = shrine_class.new(:store)
stored_location = "support/customer-service-note.txt"
uploaded_file = uploader.upload(StringIO.new(source_bytes), location: stored_location)

local_path = storage.path(uploaded_file.id).to_s
checks.check("preview grant is bound to a real local Shrine file",
             File.file?(local_path) && File.binread(local_path) == source_bytes,
             local_path)

audit  = Shrine::PreviewAuditLog.new
grants = Shrine::PreviewGrantRegistry.new
endpoint = shrine_class.preview_range_endpoint(
  authorizer: grants.method(:resolve_request),
  audit_log: audit,
  chunk_size: BLOCK_SIZE,
)

def rack_env(path_info, query_string)
  {
    "REQUEST_METHOD" => "GET",
    "PATH_INFO"      => path_info,
    "QUERY_STRING"   => query_string.to_s,
    "SERVER_NAME"    => "acceptance.example",
    "SERVER_PORT"    => "80",
    "SCRIPT_NAME"    => "",
    "rack.version"   => Rack::VERSION,
    "rack.input"     => StringIO.new(""),
    "rack.errors"    => $stderr,
    "rack.url_scheme" => "http",
  }
end

def headers_to_hash(headers)
  headers.each_with_object({}) { |(key, value), hash| hash[key] = value }
end

# --- Consumption 1: full cross-block preview --------------------------------------

storage.recorder = IORecorder.new
recorder_full = storage.recorder

grant_full = grants.issue(
  uploaded_file,
  start_offset: range_start,
  end_offset: range_end,
  ticket: "TICKET-58604-CS-OPENING",
  subject: "support-agent@example",
  granted_by: "approval-service",
  reason: "客服查看附件开头说明（仅授权字节区间）",
)

puts "\n--- Consumption 1: full cross-block preview (grant #{grant_full.id}) ---"
status_full, headers_full, body_full = endpoint.call(
  rack_env("/preview", "grant=#{grant_full.token}")
)
headers_full_hash = headers_to_hash(headers_full)
puts "Status: #{status_full}"
puts "Headers: #{JSON.generate(headers_full_hash)}"

chunks_full = []
body_full.each { |chunk| chunks_full << chunk }
body_full.close
bytes_full = chunks_full.join

File.binwrite(File.join(EVIDENCE_DIR, "preview-full.bin"), bytes_full)
File.binwrite(File.join(EVIDENCE_DIR, "source-slice.bin"), expected_slice)

chunk_evidence = chunks_full.each_with_index.map do |chunk, index|
  {
    chunk_index: index + 1,
    bytes: chunk.bytesize,
    sha256: Digest::SHA256.hexdigest(chunk),
    valid_utf8_alone: chunk.dup.force_encoding(Encoding::UTF_8).valid_encoding?,
  }
end

puts "Delivered #{bytes_full.bytesize} bytes in #{chunks_full.size} Rack chunks:"
chunk_evidence.each { |c| puts "  chunk##{c[:chunk_index]} bytes=#{c[:bytes]} sha256=#{c[:sha256][0, 16]}..." }
puts "Underlying IO: #{JSON.generate(recorder_full.summary)}"
puts "Body finished=#{body_full.finished?} closed=#{body_full.closed?}"

checks.check("full preview returns 206 Partial Content", status_full == 206, "status=#{status_full}")
checks.check("full preview Content-Range declares the validated actual interval",
             headers_full["Content-Range"] ==
               "bytes #{range_start}-#{range_end}/#{source_bytes.bytesize}",
             headers_full["Content-Range"])
checks.check("full preview Content-Length equals approved interval length",
             headers_full["Content-Length"] == range_length.to_s,
             headers_full["Content-Length"])
checks.check("full preview raw bytes exactly equal the source interval",
             bytes_full.b == expected_slice.b,
             "got=#{bytes_full.bytesize} expected=#{range_length}")
checks.check("full preview crosses at least two Rack chunks", chunks_full.size >= 2,
             "chunks=#{chunks_full.size}")
checks.check("chunk boundaries cut through multibyte text (raw reassembly still exact)",
             chunk_evidence.any? { |c| !c[:valid_utf8_alone] } &&
               bytes_full.force_encoding("UTF-8").valid_encoding?,
             "some chunk is not standalone UTF-8 but joined slice is valid")
checks.check("full consumption marks body finished", body_full.finished? == true)
checks.check("full consumption closes the Rack body", body_full.closed? == true)
checks.check("underlying local file stream was opened and closed",
             recorder_full.opens == 1 && recorder_full.closes == 1 &&
               recorder_full.last_io_closed == true,
             JSON.generate(recorder_full.summary))
checks.check("reader scanned the block grid from offset 0 through the end block and never past it",
             recorder_full.reads.size == (range_end / BLOCK_SIZE) + 1 &&
               recorder_full.reads.all? { |r| r[:offset] <= range_end },
             "reads=#{recorder_full.reads.map { |r| r[:offset] }}")

# --- Consumption 2: early termination --------------------------------------------

storage.recorder = IORecorder.new
recorder_early = storage.recorder

grant_early = grants.issue(
  uploaded_file,
  start_offset: range_start,
  end_offset: range_end,
  ticket: "TICKET-58604-CS-INTERRUPTED",
  subject: "support-agent@example",
  granted_by: "approval-service",
  reason: "客服预览中途关闭页面（消费提前结束）",
)

puts "\n--- Consumption 2: early-ended preview (grant #{grant_early.id}) ---"
status_early, headers_early, body_early = endpoint.call(
  rack_env("/preview", "grant=#{grant_early.token}")
)
headers_early_hash = headers_to_hash(headers_early)
puts "Status: #{status_early}"
puts "Headers: #{JSON.generate(headers_early_hash)}"

early_chunks = []
body_early.each do |chunk|
  early_chunks << chunk
  break # stop after the first delivered cross-block slice, like a client disconnect
end
body_early.close
bytes_early = early_chunks.join
File.binwrite(File.join(EVIDENCE_DIR, "preview-early.bin"), bytes_early)

puts "Early consumption delivered #{bytes_early.bytesize}/#{range_length} bytes " \
     "in #{early_chunks.size} chunk(s), then closed."
puts "Underlying IO: #{JSON.generate(recorder_early.summary)}"
puts "Body finished=#{body_early.finished?} closed=#{body_early.closed?}"

early_close_event = audit.for("preview_stream_closed").last
checks.check("early preview still returns 206 with the full approved range headers",
             status_early == 206 &&
               headers_early["Content-Range"] ==
                 "bytes #{range_start}-#{range_end}/#{source_bytes.bytesize}")
checks.check("early consumption delivered only a prefix of the approved bytes",
             bytes_early.bytesize > 0 && bytes_early.bytesize < range_length,
             "delivered=#{bytes_early.bytesize}/#{range_length}")
checks.check("early bytes are an exact prefix of the approved slice",
             expected_slice.start_with?(bytes_early.b))
checks.check("early termination is recorded as not completed",
             body_early.finished? == false && early_close_event &&
               early_close_event[:completed] == false,
             early_close_event.inspect)
checks.check("early consumption still closes the underlying stream",
             body_early.closed? == true && recorder_early.closes == 1 &&
               recorder_early.last_io_closed == true,
             JSON.generate(recorder_early.summary))
checks.check("early stop never reads beyond the block that yields the first slice",
             recorder_early.reads.all? { |r| r[:offset] < range_end })

# --- Unauthorized FULL download through the existing separate authorization --------

signed_full_url = uploaded_file.download_url(expires_in: 3600)
signed_uri = URI.parse(signed_full_url)
serialized_file = signed_uri.path.sub(%r{\A/download/}, "")
valid_full_query = signed_uri.query

storage.recorder = IORecorder.new
recorder_denied_full = storage.recorder

puts "\n--- Unauthorized full download (forged signature, existing download_endpoint) ---"
denied_status, denied_headers, denied_body = shrine_class.download_endpoint.call(
  rack_env("/#{serialized_file}", "signature=forged-signature&expires_at=#{Time.now.to_i + 3600}")
)
denied_headers_hash = headers_to_hash(denied_headers)
denied_body_text = denied_body.each.map { |part| part }.join
puts "Status: #{denied_status}"
puts "Headers: #{JSON.generate(denied_headers_hash)}"
puts "Body: #{denied_body_text.inspect}"
puts "Storage opens during denied full request: #{recorder_denied_full.opens}"

checks.check("unauthorized full download is rejected by the existing signature authorization",
             denied_status == 403, "status=#{denied_status}")
checks.check("unauthorized full request never opened the file/body stream",
             recorder_denied_full.opens == 0 && recorder_denied_full.reads.empty?,
             JSON.generate(recorder_denied_full.summary))
checks.check("unauthorized full response uses a static error body, not a file body",
             denied_body.is_a?(Array) && denied_body_text.include?("Signature"),
             denied_body.class.name)

# The same full-download entry with a valid separate authorization still works
# and returns every original byte (the preview restriction does not replace it).
storage.recorder = IORecorder.new
recorder_ok_full = storage.recorder

puts "\n--- Authorized full download (valid signed URL) ---"
ok_status, ok_headers, ok_body = shrine_class.download_endpoint.call(
  rack_env("/#{serialized_file}", valid_full_query)
)
ok_headers_hash = headers_to_hash(ok_headers)
full_chunks = []
ok_body.each { |chunk| full_chunks << chunk }
ok_body.close if ok_body.respond_to?(:close)
bytes_full_download = full_chunks.join
File.binwrite(File.join(EVIDENCE_DIR, "full-download.bin"), bytes_full_download)

puts "Status: #{ok_status}; Content-Length=#{ok_headers["Content-Length"]}; " \
     "delivered=#{bytes_full_download.bytesize} bytes"
puts "Underlying IO: #{JSON.generate(recorder_ok_full.summary)}"

checks.check("valid separate authorization still serves the complete file",
             ok_status == 200 && bytes_full_download.b == source_bytes.b,
             "delivered=#{bytes_full_download.bytesize}/#{source_bytes.bytesize}")
checks.check("authorized full download opens and closes the local stream",
             recorder_ok_full.opens == 1 && recorder_ok_full.closes == 1 &&
               recorder_ok_full.last_io_closed == true)
checks.check("full download carries no preview-only range headers",
             ok_headers["Content-Length"].to_s == source_bytes.bytesize.to_s &&
               ok_headers["Content-Range"].nil?,
             "content-length=#{ok_headers["Content-Length"]}, content-range=#{ok_headers["Content-Range"].inspect}")

# --- Unknown grant on the preview entry also opens nothing ------------------------

storage.recorder = IORecorder.new
recorder_denied_preview = storage.recorder
bad_status, bad_headers, bad_body = endpoint.call(rack_env("/preview", "grant=unknown-token"))
bad_body_text = bad_body.each.map { |part| part }.join
checks.check("unknown preview grant is rejected with 403 and opens no stream",
             bad_status == 403 && recorder_denied_preview.opens == 0 &&
               bad_body_text.include?("authorization"),
             "status=#{bad_status}")

# --- Persist evidence -------------------------------------------------------------

audit.write_jsonl(File.join(EVIDENCE_DIR, "audit-log.jsonl"))

report = {
  task_id: "FB-20261208-WORK-58604",
  title: "预览端点按授权交付实际字节区间",
  generated_at: Time.now.utc.iso8601(6),
  environment: { ruby: RUBY_VERSION, ruby_platform: RUBY_PLATFORM, rack: Rack::RELEASE },
  fixture: {
    storage_directory: storage_dir,
    local_path: local_path,
    location: stored_location,
    bytesize: source_bytes.bytesize,
    sha256: Digest::SHA256.hexdigest(source_bytes),
    multibyte: true,
  },
  authorization: {
    block_size: BLOCK_SIZE,
    range_start: range_start,
    range_end: range_end,
    range_length: range_length,
    start_mod_block: range_start % BLOCK_SIZE,
    end_plus_one_mod_block: (range_end + 1) % BLOCK_SIZE,
    blocks_touched: blocks_touched,
    misaligned_edges: misaligned,
    grant_full_id: grant_full.id,
    grant_early_id: grant_early.id,
  },
  preview_full_consumption: {
    status: status_full,
    headers: headers_full_hash,
    chunk_count: chunks_full.size,
    chunks: chunk_evidence,
    delivered_bytes: bytes_full.bytesize,
    sha256: Digest::SHA256.hexdigest(bytes_full),
    matches_source_slice: bytes_full.b == expected_slice.b,
    body_finished: body_full.finished?,
    body_closed: body_full.closed?,
    stream_io: recorder_full.summary,
  },
  preview_early_consumption: {
    status: status_early,
    headers: headers_early_hash,
    chunk_count: early_chunks.size,
    delivered_bytes: bytes_early.bytesize,
    expected_range_length: range_length,
    bytes: bytes_early.unpack1("H*"),
    exact_prefix_of_approved_slice: expected_slice.start_with?(bytes_early.b),
    body_finished: body_early.finished?,
    body_closed: body_early.closed?,
    stream_io: recorder_early.summary,
    close_audit_event: early_close_event,
  },
  full_download_unauthorized: {
    status: denied_status,
    headers: denied_headers_hash,
    body: denied_body_text,
    storage_opens: recorder_denied_full.opens,
    storage_reads: recorder_denied_full.reads.size,
    body_class: denied_body.class.name,
  },
  full_download_authorized: {
    status: ok_status,
    headers: ok_headers_hash,
    delivered_bytes: bytes_full_download.bytesize,
    sha256: Digest::SHA256.hexdigest(bytes_full_download),
    matches_source: bytes_full_download.b == source_bytes.b,
    stream_io: recorder_ok_full.summary,
  },
  preview_unknown_grant: { status: bad_status, body: bad_body_text, storage_opens: recorder_denied_preview.opens },
  audit_event_count: audit.events.size,
  audit_events: audit.events,
  checks: checks.results,
  all_passed: checks.all_passed?,
}

File.write(File.join(EVIDENCE_DIR, "report.json"), JSON.pretty_generate(report))

compact_io = lambda do |io|
  offsets = io[:reads].map { |read| read[:offset] }
  grid = offsets.empty? ? "no reads" : "offsets #{offsets.first}..#{offsets.last} (#{offsets.size} blocks)"
  "opens=#{io[:opens]}, closes=#{io[:closes]}, underlying_closed=#{io[:last_io_closed]}, #{grid}"
end

summary_md = +<<~MD
  # Preview range acceptance evidence — FB-20261208-WORK-58604

  Generated: #{report[:generated_at]} (Ruby #{report[:environment][:ruby]}, Rack #{report[:environment][:rack]})

  ## Scenario

  - Fixture: `#{report[:fixture][:local_path]}` (#{report[:fixture][:bytesize]} bytes, sha256 `#{report[:fixture][:sha256]}`), multibyte UTF-8 Chinese notice.
  - Approved interval: bytes `#{report[:authorization][:range_start]}..#{report[:authorization][:range_end]}` (length #{report[:authorization][:range_length]}), block size #{report[:authorization][:block_size]}.
  - Misalignment: `start % block = #{report[:authorization][:start_mod_block]}`, `(end+1) % block = #{report[:authorization][:end_plus_one_mod_block]}`, blocks touched #{report[:authorization][:blocks_touched]}; edges cut the 16-byte read grid.

  ## Consumption 1 — full cross-block preview

  - Status: **#{report[:preview_full_consumption][:status]}**
  - Response headers:

  ```json
  #{JSON.pretty_generate(report[:preview_full_consumption][:headers])}
  ```

  - Delivered #{report[:preview_full_consumption][:delivered_bytes]} bytes in #{report[:preview_full_consumption][:chunk_count]} Rack chunks; sha256 `#{report[:preview_full_consumption][:sha256]}`.
  - Raw bytes match the source interval: **#{report[:preview_full_consumption][:matches_source_slice] ? "yes" : "NO"}** (`preview-full.bin` == `source-slice.bin`, identical SHA-256).
  - Body finished: #{report[:preview_full_consumption][:body_finished]}; body closed: #{report[:preview_full_consumption][:body_closed]}; underlying IO: #{compact_io.call(report[:preview_full_consumption][:stream_io])}.

  ## Consumption 2 — early termination

  - Status: **#{report[:preview_early_consumption][:status]}**; headers declare the same validated `Content-Range`.
  - Delivered #{report[:preview_early_consumption][:delivered_bytes]}/#{report[:preview_early_consumption][:expected_range_length]} bytes after the first chunk, then `close`.
  - Exact prefix of approved slice: **#{report[:preview_early_consumption][:exact_prefix_of_approved_slice] ? "yes" : "NO"}** (`preview-early.bin`).
  - Recorded completion: `completed=#{report[:preview_early_consumption][:close_audit_event][:completed]}`; stream closed: #{report[:preview_early_consumption][:body_closed]}; underlying IO: #{compact_io.call(report[:preview_early_consumption][:stream_io])}.

  ## Full download — existing separate authorization

  - Unauthorized forged signature: status **#{report[:full_download_unauthorized][:status]}**, body `#{report[:full_download_unauthorized][:body]}`; storage opens=#{report[:full_download_unauthorized][:storage_opens]} and reads=#{report[:full_download_unauthorized][:storage_reads]} (no file body/stream opened).
  - Valid signed URL: status **#{report[:full_download_authorized][:status]}**, #{report[:full_download_authorized][:delivered_bytes]} bytes, matches source: **#{report[:full_download_authorized][:matches_source] ? "yes" : "NO"}** (`full-download.bin`); IO: #{compact_io.call(report[:full_download_authorized][:stream_io])}.

  ## Checks

  #{checks.results.map { |c| "- [#{c[:passed] ? "x" : " "}] #{c[:name]}#{c[:detail] ? " — `#{c[:detail]}`" : ""}" }.join("\n")}

  **Result: #{checks.results.count { |c| c[:passed] }}/#{checks.results.size} checks passed; all_passed=#{report[:all_passed]}.**

  Full per-block geometry and every lifecycle event are in `report.json` and `audit-log.jsonl` (#{report[:audit_event_count]} events).
MD
File.write(File.join(EVIDENCE_DIR, "SUMMARY.md"), summary_md)

puts "\n" + "=" * 78
puts "Evidence written to #{EVIDENCE_DIR}"
puts "Audit events: #{audit.events.size} -> audit-log.jsonl"
puts "Checks: #{checks.results.count { |c| c[:passed] }} passed, #{checks.results.count { |c| !c[:passed] }} failed"
puts "=" * 78

exit(checks.all_passed? ? 0 : 1)
