# frozen_string_literal: true

# Acceptance scenario for FB-20261207-WORK-58599.
#
# Runs the exact required simulation against in-memory Shrine storages:
#
#   World "drift"  : primary V1 -> mirror A succeeds, mirror B fails mid-write;
#                    the same primary key is then replaced with V2; the OLD
#                    mirror task is retried after a simulated worker restart
#                    and must be fenced by version, without any mirror write;
#                    the report names V2 as the version to republish; a new
#                    V2 task then completes both mirrors.
#   World "stable"  : same first phase, but the source is never replaced;
#                    the retry resumes the old task and only the missing
#                    target B is uploaded (A is never re-uploaded).
#
# Every storage call is audited: bytes each target read from the source,
# bytes it committed, partial writes, attempt counts and verified receipts
# are collected into tmp/mirror-recovery-evidence.json and printed.
#
# Run:
#   ruby examples/mirror_recovery_scenario.rb
#   .feedback/bundle-env exec ruby -Ilib examples/mirror_recovery_scenario.rb

require "digest"
require "fileutils"
require "json"
require "stringio"
require "time"

ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(ROOT, "lib")) unless $LOAD_PATH.include?(File.join(ROOT, "lib"))

require "shrine"
require "shrine/storage/memory"
require "shrine/plugins/mirroring"
require "shrine/plugins/mirror_recovery"

KEY = "feedback-58599/attachments/photo.bin"

V1 = ("FEEDBACK-58599 shrine mirror recovery | VERSION-1 committed first\n" + ("v1-content-block-" * 24)).b
V2 = ("FEEDBACK-58599 shrine mirror recovery | VERSION-2 reused same key\n" + ("v2-new-version-" * 28)).b
V0 = ("FEEDBACK-58599 shrine mirror recovery | STABLE version never changed\n" + ("stable-block-" * 26)).b

FAULT_PARTIAL_BYTES = 64

def version_of(bytes)
  Shrine::Mirror::Version.of_bytes(bytes)
end

V1_VER = version_of(V1)
V2_VER = version_of(V2)
V0_VER = version_of(V0)

# ---------------------------------------------------------------------------
# Auditable in-memory storage: records every upload attempt with the exact
# number of bytes consumed from the incoming stream and committed, and can
# fail a configured upload call mid-write after consuming N bytes.
# ---------------------------------------------------------------------------

class SimulatedWriteFailure < StandardError; end

class AuditedStringIO < StringIO
  def initialize(content, events, storage_name, location)
    super(content)
    @events = events
    @storage_name = storage_name
    @location = location
  end

  def read(*args)
    chunk = super(*args)
    if chunk && !chunk.empty?
      @events << {
        storage: @storage_name, location: @location,
        bytes: chunk.bytesize, at: Time.now.utc.iso8601
      }
    end
    chunk
  end
end

class AuditedMemory < Shrine::Storage::Memory
  attr_reader :name, :upload_log, :read_events, :partial_writes, :upload_calls

  def initialize(name, store = {}, faults: {})
    super(store)
    @name = name
    @faults = faults # { call_number => { after_bytes: Integer } }
    @upload_log = []
    @read_events = []
    @partial_writes = []
    @upload_calls = 0
  end

  def upload(io, id, **options)
    @upload_calls += 1
    call_number = @upload_calls
    record = {
      storage: @name, location: id, call: call_number,
      bytes_read_from_source: 0, bytes_committed: 0,
      outcome: "ok", sha256: nil, error: nil, at: Time.now.utc.iso8601
    }
    @upload_log << record

    fault = @faults[call_number]
    if fault
      partial = io.read(fault[:after_bytes])
      partial = partial.to_s
      record[:bytes_read_from_source] += partial.bytesize
      @partial_writes << {
        storage: @name, location: id, call: call_number,
        partial_bytes: partial.bytesize,
        partial_sha256: Digest::SHA256.hexdigest(partial),
        prefix_matches_v1: partial == V1[0, partial.bytesize]
      }
      record[:outcome] = "failed_mid_write"
      record[:error] =
        "#{@name} write to #{id} interrupted after " \
        "#{partial.bytesize} of #{fault[:after_bytes]} requested bytes"
      raise SimulatedWriteFailure, record[:error]
    end

    buffer = +""
    loop do
      chunk = io.read(65_536)
      break if chunk.nil? || chunk.empty?
      buffer << chunk
      record[:bytes_read_from_source] += chunk.bytesize
    end

    store[id] = buffer
    record[:bytes_committed] = buffer.bytesize
    record[:sha256] = Digest::SHA256.hexdigest(buffer)
    buffer
  end

  def open(id, **)
    bytes = store.fetch(id)
    AuditedStringIO.new(bytes, @read_events, @name, id)
  rescue KeyError
    raise Shrine::FileNotFound, "file #{id.inspect} not found on storage #{@name}"
  end
end

# ---------------------------------------------------------------------------
# Tiny assertion/report recorder.
# ---------------------------------------------------------------------------

class Report
  attr_reader :checks, :sections

  def initialize
    @checks = []
    @sections = []
  end

  def section(title)
    @sections << title
    puts
    puts "=" * 78
    puts title
    puts "=" * 78
  end

  def check(name, condition, detail = nil)
    passed = !!condition
    @checks << { name: name, passed: passed, detail: detail ? detail.to_s : nil }
    puts "#{passed ? "PASS" : "FAIL"}  #{name}#{"  | #{detail}" if detail}"
    passed
  end

  def passed?
    @checks.none? { |check| !check[:passed] }
  end

  def summary
    passed = @checks.count { |check| check[:passed] }
    { total: @checks.size, passed: passed, failed: @checks.size - passed }
  end
end

REPORT = Report.new

def short(digest)
  digest.to_s[0, 12]
end

def readback_version(storage, key)
  io = storage.open(key)
  Shrine::Mirror::Version.of_io(io)
ensure
  io.close if io.respond_to?(:close)
end

def build_world(label, backup_b_faults)
  state_path = File.join(ROOT, "tmp", "mirror-state-#{label}.json")
  FileUtils.rm_f(state_path)

  primary = AuditedMemory.new("primary")
  backup_a = AuditedMemory.new("backup_a")
  backup_b = AuditedMemory.new("backup_b", faults: backup_b_faults)

  shrine_class = Class.new(Shrine)
  shrine_class.storages[:primary] = primary
  shrine_class.storages[:backup_a] = backup_a
  shrine_class.storages[:backup_b] = backup_b

  # Shrine first uploads to the primary storage; the mirroring plugin knows
  # the two backup targets for the :primary source.
  shrine_class.plugin :mirroring, mirror: { primary: %i[backup_a backup_b] }, delete: false
  state_store = Shrine::Mirror::JsonStateStore.new(state_path)
  shrine_class.plugin :mirror_recovery, state_store: state_store

  coordinator = shrine_class.mirror_recovery
  {
    label: label, primary: primary, backup_a: backup_a, backup_b: backup_b,
    shrine_class: shrine_class, store: state_store, coordinator: coordinator,
    state_path: state_path, restarted: nil
  }
end

# Simulates a background worker process restart: a brand-new store loaded
# from the persisted JSON state and a brand-new coordinator/worker.
def restart_worker(world)
  store = Shrine::Mirror::JsonStateStore.new(world[:state_path])
  coordinator = Shrine::Mirror::Coordinator.new(world[:shrine_class], store)
  world[:restarted] = { store: store, coordinator: coordinator }
  coordinator
end

def task_table(source)
  store =
    case source
    when Shrine::Mirror::StateStore then source
    when Hash then source[:store]
    else source.store
    end
  rows = []
  store.tasks.each do |task|
    task.mirror_keys.each do |key|
      target = task.target(key)
      rows << {
        task_id: task.id[0, 18], task_status: task.status, target: key.to_s,
        target_status: target.status, attempts: target.attempts,
        pinned_version: task.source_version.identity,
        receipt: target.receipt&.checksum,
        receipt_bytes: target.receipt&.bytes_written,
        last_error: target.last_error
      }
    end
  end
  rows
end

def print_task_table(title, world)
  puts "  -- #{title} --"
  format = "  %-18s %-7s %-9s %-5s %-70s %-10s"
  puts format % ["task", "state", "target", "try", "receipt / error", "bytes"]
  task_table(world).each do |row|
    receipt = row[:receipt] ? "#{row[:receipt]} (#{row[:receipt_bytes]}B)" : (row[:last_error] || "-")
    puts format % [row[:task_id], row[:task_status], row[:target], row[:attempts],
                   receipt.to_s[0, 68], row[:receipt_bytes] || "-"]
  end
end

def print_storage_ledger(title, storage)
  puts "  -- #{title} (#{storage.name}) --"
  storage.upload_log.each do |log|
    puts "   upload##{log[:call]} key=#{log[:location]} read_from_source=#{log[:bytes_read_from_source]}B " \
         "committed=#{log[:bytes_committed]}B outcome=#{log[:outcome]} " \
         "sha256=#{short(log[:sha256])}#{log[:error] ? " error=#{log[:error].split(": ").last[0, 60]}" : ""}"
  end
  read_totals = storage.read_events.group_by { |event| event[:location] }
  read_totals.each do |location, events|
    puts "   read  key=#{location} chunks=#{events.size} total_bytes=#{events.sum { |e| e[:bytes] }}"
  end
end

# ===========================================================================
# WORLD 1: source version replaced between the failed first run and retry
# ===========================================================================

REPORT.section("场景一（换版）：V1 镜像 A 成功、B 写入途中失败；重试前同键主对象被替换为 V2")

drift = build_world("drift", { 1 => { after_bytes: FAULT_PARTIAL_BYTES } })

REPORT.check("常量内容不同版本", V1 != V2 && V1_VER.digest != V2_VER.digest,
             "V1=#{V1_VER.identity} (#{V1_VER.size}B); V2=#{V2_VER.identity} (#{V2_VER.size}B)")
REPORT.check("故障注入点小于 V1 长度", FAULT_PARTIAL_BYTES < V1.bytesize,
             "mid-write after #{FAULT_PARTIAL_BYTES}/#{V1.bytesize} bytes")

# --- Step 1: real Shrine upload to primary at the reused key ---------------
drift[:shrine_class].new(:primary).upload(StringIO.new(V1), location: KEY)
task1 = drift[:store].tasks.first

REPORT.check("主存储经 Shrine 上传 V1 到固定键", drift[:primary].store[KEY] == V1,
             "primary[#{KEY}] = #{V1.bytesize} bytes")
REPORT.check("主上传后自动入队可恢复镜像任务（绑定 V1 指纹）",
             !task1.nil? && task1.status == "open" && task1.source_version == V1_VER &&
             task1.mirror_keys == %i[backup_a backup_b],
             "task=#{task1&.id} pinned=#{task1&.source_version&.identity}")

# --- Step 2: first background run: A succeeds, B fails mid-write ----------
first_outcome = drift[:coordinator].run_once.first

a_state = task1.target(:backup_a)
b_state = task1.target(:backup_b)
a_log1 = drift[:backup_a].upload_log[0]
b_log1 = drift[:backup_b].upload_log[0]
b_partial = drift[:backup_b].partial_writes[0]

REPORT.check("首轮结果为 partial（一个目标未确认）", first_outcome&.kind == :partial,
             "outcome=#{first_outcome&.kind}")
REPORT.check("目标 A 首次尝试成功并取得 V1 回执",
             a_state.succeeded? && a_state.attempts == 1 &&
             a_state.receipt.checksum == V1_VER.identity && a_state.receipt.bytes_written == V1.bytesize,
             "A attempts=#{a_state.attempts} receipt=#{a_state.receipt&.checksum}")
REPORT.check("目标 B 首次尝试写入途中失败、尝试次数记为 1",
             b_state.failed? && b_state.attempts == 1 &&
             b_state.last_error.to_s.include?("SimulatedWriteFailure"),
             "B attempts=#{b_state.attempts} error=#{b_state.last_error}")
REPORT.check("A 实际从源读取并写入的字节恰好是 V1 全部字节",
             a_log1[:bytes_read_from_source] == V1.bytesize &&
             a_log1[:bytes_committed] == V1.bytesize && a_log1[:sha256] == V1_VER.digest,
             "read=#{a_log1[:bytes_read_from_source]} committed=#{a_log1[:bytes_committed]}")
REPORT.check("B 失败时只从源读取了故障点之前的字节且未提交完整对象",
             b_log1[:outcome] == "failed_mid_write" &&
             b_log1[:bytes_read_from_source] == FAULT_PARTIAL_BYTES &&
             b_log1[:bytes_committed] == 0 &&
             b_partial[:partial_bytes] == FAULT_PARTIAL_BYTES &&
             b_partial[:prefix_matches_v1],
             "B consumed=#{b_log1[:bytes_read_from_source]} partial=#{b_partial[:partial_bytes]}B")
REPORT.check("A 存储中的字节独立复核为 V1", readback_version(drift[:backup_a], KEY) == V1_VER)
REPORT.check("B 的失败写入没有留下已提交对象", !drift[:backup_b].exists?(KEY))
REPORT.check("A 存储最终字节等于 V1", drift[:backup_a].store[KEY] == V1)

print_storage_ledger("主存储写入/读取台账（首轮前后）", drift[:primary])
print_storage_ledger("镜像 A 字节台账", drift[:backup_a])
print_storage_ledger("镜像 B 字节台账（含中途失败）", drift[:backup_b])
print_task_table("首轮后的持久化任务状态", drift)

# --- Step 3: reuse the same primary key with a new version BEFORE retry ----
drift[:primary].upload(StringIO.new(V2), KEY) # direct storage replacement = location reuse
REPORT.check("重试前同键主对象已被替换为 V2", drift[:primary].store[KEY] == V2 &&
             readback_version(drift[:primary], KEY) == V2_VER,
             "primary now=#{V2_VER.identity} (#{V2.bytesize}B)")

# --- Step 4: simulated restart: reload durable state, retry the OLD task ---
coord2 = restart_worker(drift)
reloaded = coord2.store.fetch(task1.id)
REPORT.check("重启后从 JSON 状态恢复任务与每目标确认位",
             coord2.store.size == 1 && reloaded.target(:backup_a).succeeded? &&
             reloaded.target(:backup_a).attempts == 1 &&
             reloaded.target(:backup_b).failed? && reloaded.target(:backup_b).attempts == 1,
             "state file=#{File.basename(drift[:state_path])}")

a_calls_before_retry = drift[:backup_a].upload_log.size
b_calls_before_retry = drift[:backup_b].upload_log.size

stale_outcome = coord2.run_task(reloaded.id)
stale_task = coord2.store.fetch(task1.id)

REPORT.check("旧任务重试被版本围栏判定为 stale（不执行任何镜像写入）",
             stale_outcome&.kind == :stale && stale_task.stale? &&
             stale_outcome.current_version == V2_VER && stale_task.republish_version == V2_VER,
             "kind=#{stale_outcome&.kind} pinned=#{short(stale_task.source_version.digest)} " \
             "current=#{short(stale_task.republish_version&.digest)}")
REPORT.check("失效报告明确指出需要重新发布的当前版本是 V2",
             stale_task.stale_notice.include?(V2_VER.identity) &&
             stale_task.stale_notice.include?("Republish the current source version"),
             "notice names #{V2_VER.identity}")
REPORT.check("围栏重试期间 A、B 均无新的上传调用（已成功 A 不重复上传，B 未被旧任务写入）",
             drift[:backup_a].upload_log.size == a_calls_before_retry &&
             drift[:backup_b].upload_log.size == b_calls_before_retry,
             "A calls #{a_calls_before_retry}->#{drift[:backup_a].upload_log.size}; " \
             "B calls #{b_calls_before_retry}->#{drift[:backup_b].upload_log.size}")
REPORT.check("之前承诺的 A 备份仍是 V1，未被旧任务用 V2 覆盖",
             drift[:backup_a].store[KEY] == V1 && readback_version(drift[:backup_a], KEY) == V1_VER)
REPORT.check("B 仍无已提交对象，且旧任务没有增加 B 的尝试次数",
             !drift[:backup_b].exists?(KEY) && stale_task.target(:backup_b).attempts == 1)
REPORT.check("A 的旧回执仍绑定 V1 且尝试次数保持 1",
             stale_task.target(:backup_a).attempts == 1 &&
             stale_task.target(:backup_a).receipt.checksum == V1_VER.identity)
fence_reads_v2 = drift[:primary].read_events.any? { |event| event[:location] == KEY && event[:bytes] == V2.bytesize }
REPORT.check("围栏确实重新读取了当前主对象并读到 V2 字节", fence_reads_v2,
             "primary read events total #{drift[:primary].read_events.size}")
persisted_state = JSON.parse(File.read(drift[:state_path]))
REPORT.check("磁盘状态中旧任务已持久化为 stale 并记录围栏版本",
             persisted_state["tasks"].first["status"] == "stale" &&
             persisted_state["tasks"].first["fence"]["current"]["digest"] == V2_VER.digest)

puts
puts "  ---------------- 旧任务的失效回执（stale notice） ----------------"
stale_task.stale_notice.each_line { |line| puts "  | #{line.chomp}" }
puts "  ------------------------------------------------------------------"

# --- Step 5: act on the report: publish the current V2 as a NEW task ------
task2 = coord2.enqueue_current(source_storage_key: :primary, location: KEY)
republish_outcomes = coord2.run_once
v2_outcome = republish_outcomes.find { |outcome| outcome.task.id == task2.id }

REPORT.check("按失效报告为当前 V2 建立新镜像任务并一次跑完全部目标",
             task2.source_version == V2_VER && v2_outcome&.kind == :complete &&
             task2.complete?,
             "new task=#{task2.id[0, 18]} outcome=#{v2_outcome&.kind}")
REPORT.check("新任务中 A、B 各尝试 1 次且回执均为 V2",
             task2.target(:backup_a).attempts == 1 && task2.target(:backup_b).attempts == 1 &&
             task2.target(:backup_a).receipt.checksum == V2_VER.identity &&
             task2.target(:backup_b).receipt.checksum == V2_VER.identity)
REPORT.check("重发后两个备份存储的最终字节都等于 V2（独立读回校验）",
             drift[:backup_a].store[KEY] == V2 && drift[:backup_b].store[KEY] == V2 &&
             readback_version(drift[:backup_a], KEY) == V2_VER &&
             readback_version(drift[:backup_b], KEY) == V2_VER)
REPORT.check("存储级总调用数符合预期：A=2（V1 成功 + V2 重发），B=2（V1 中途失败 + V2 成功）",
             drift[:backup_a].upload_log.size == 2 && drift[:backup_b].upload_log.size == 2 &&
             drift[:backup_b].upload_log[1][:outcome] == "ok" &&
             drift[:backup_b].upload_log[1][:sha256] == V2_VER.digest,
             "A calls=#{drift[:backup_a].upload_log.size}; B calls=#{drift[:backup_b].upload_log.size}")

print_storage_ledger("换版世界：镜像 A 完整台账", drift[:backup_a])
print_storage_ledger("换版世界：镜像 B 完整台账", drift[:backup_b])
print_task_table("换版世界：全部任务与最终回执", drift[:restarted][:coordinator])

# ===========================================================================
# WORLD 2: source unchanged -> retry fills only the missing target
# ===========================================================================

REPORT.section("场景二（源未变更对照）：A 成功、B 中途失败；原样重试只补齐 B")

stable = build_world("stable", { 1 => { after_bytes: FAULT_PARTIAL_BYTES } })
stable[:shrine_class].new(:primary).upload(StringIO.new(V0), location: KEY)
task0 = stable[:store].tasks.first
stable[:coordinator].run_once

s_a = task0.target(:backup_a)
s_b = task0.target(:backup_b)
REPORT.check("对照场景首轮：A 成功（V0）、B 中途失败",
             s_a.succeeded? && s_a.receipt.checksum == V0_VER.identity &&
             s_b.failed? && s_b.attempts == 1,
             "A=#{s_a.status} try=#{s_a.attempts}; B=#{s_b.status} try=#{s_b.attempts}")

coord_s2 = restart_worker(stable)
reloaded0 = coord_s2.store.fetch(task0.id)
a_calls_stable = stable[:backup_a].upload_log.size
b_calls_stable = stable[:backup_b].upload_log.size

retry_outcome = coord_s2.run_task(reloaded0.id)
retry_task = coord_s2.store.fetch(task0.id)

REPORT.check("源版本未变时旧任务重试成功补齐（outcome=complete）",
             retry_outcome&.kind == :complete && retry_task.complete?)
REPORT.check("已确认的 A 没有重复上传（存储调用数仍为 1，尝试次数仍为 1）",
             stable[:backup_a].upload_log.size == a_calls_stable &&
             retry_task.target(:backup_a).attempts == 1 &&
             stable[:backup_a].upload_log[0][:sha256] == V0_VER.digest,
             "A upload calls=#{stable[:backup_a].upload_log.size}")
REPORT.check("缺失的 B 进行第 2 次尝试并完整写入 V0",
             stable[:backup_b].upload_log.size == b_calls_stable + 1 &&
             retry_task.target(:backup_b).attempts == 2 &&
             retry_task.target(:backup_b).succeeded? &&
             retry_task.target(:backup_b).receipt.checksum == V0_VER.identity &&
             stable[:backup_b].upload_log[1][:outcome] == "ok" &&
             stable[:backup_b].upload_log[1][:bytes_committed] == V0.bytesize,
             "B attempts=#{retry_task.target(:backup_b).attempts}")
REPORT.check("两个备份最终字节均为 V0 且读回校验一致",
             stable[:backup_a].store[KEY] == V0 && stable[:backup_b].store[KEY] == V0 &&
             readback_version(stable[:backup_a], KEY) == V0_VER &&
             readback_version(stable[:backup_b], KEY) == V0_VER)

# Idempotent sweep: a later background tick must do nothing.
sweep = coord_s2.run_once
direct_again = coord_s2.run_task(retry_task.id)
REPORT.check("全部确认后的周期扫描不再产生任何上传，重复执行返回 already_complete",
             sweep.empty? && direct_again.kind == :already_complete &&
             stable[:backup_a].upload_log.size == 1 && stable[:backup_b].upload_log.size == 2)

print_storage_ledger("稳定世界：镜像 A 台账（仅一次上传）", stable[:backup_a])
print_storage_ledger("稳定世界：镜像 B 台账（失败 + 补齐）", stable[:backup_b])
print_task_table("稳定世界：重试后的最终任务状态", coord_s2)

# ===========================================================================
# Evidence artifact + final verdict
# ===========================================================================

evidence = {
  scenario: "FB-20261207-WORK-58599 mirror recovery",
  generated_at: Time.now.utc.iso8601,
  ruby: RUBY_VERSION,
  key: KEY,
  versions: {
    v1: V1_VER.to_h.merge("identity" => V1_VER.identity),
    v2: V2_VER.to_h.merge("identity" => V2_VER.identity),
    v0: V0_VER.to_h.merge("identity" => V0_VER.identity)
  },
  fault_partial_bytes: FAULT_PARTIAL_BYTES,
  checks: REPORT.checks,
  drift: {
    state_file: drift[:state_path],
    tasks: task_table(drift[:restarted][:coordinator]),
    ledger: {
      primary: drift[:primary].upload_log,
      backup_a: drift[:backup_a].upload_log,
      backup_b: drift[:backup_b].upload_log
    }
  },
  stable: {
    state_file: stable[:state_path],
    tasks: task_table(coord_s2),
    ledger: {
      primary: stable[:primary].upload_log,
      backup_a: stable[:backup_a].upload_log,
      backup_b: stable[:backup_b].upload_log
    }
  },
  summary: REPORT.summary
}

evidence_path = File.join(ROOT, "tmp", "mirror-recovery-evidence.json")
FileUtils.mkdir_p(File.dirname(evidence_path))
File.write(evidence_path, JSON.pretty_generate(evidence))

REPORT.section("核对结论")
puts "  检查项：#{REPORT.summary[:passed]}/#{REPORT.summary[:total]} 通过"
puts "  证据 JSON：#{evidence_path}"
puts "  状态文件：#{drift[:state_path]}"
puts "            #{stable[:state_path]}"
if REPORT.passed?
  puts
  puts "  ALL ACCEPTANCE CHECKS PASSED"
  puts "  - 已成功目标（A）在任何重试中都没有重复上传。"
  puts "  - B 的首次写入在 #{FAULT_PARTIAL_BYTES} 字节处中途失败，尝试次数与部分字节均被记录。"
  puts "  - 同键主对象换为 V2 后，旧任务经版本围栏判定 stale，零镜像写入，"
  puts "    其回执明确要求重新发布 #{V2_VER.identity}。"
  puts "  - 按报告发布 V2 新任务后，两个备份最终一致持有 V2。"
  puts "  - 源未变更的对照重试仅补齐 B（第 2 次尝试成功），A 保持 1 次上传。"
  exit 0
else
  puts
  puts "  ACCEPTANCE CHECKS FAILED"
  REPORT.checks.each { |check| puts "    FAIL #{check[:name]} -- #{check[:detail]}" unless check[:passed] }
  exit 1
end
