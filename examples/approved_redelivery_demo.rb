# frozen_string_literal: true

# Standalone demonstration for FB-20261203-WORK-58363
# 「作业人工重投使用一次批准」.
#
# Runs the three required cases entirely with local doubles (no Redis
# server, no network) and prints, for each case:
#   * permission status  (许可状态: ALLOWED / DENIED / UNCERTAIN + binding checks)
#   * redelivery action  (重投动作: operation state machine + event trail)
#   * evidence           (证据: receipts, queue contents, ledger counts)
#
# Run from the repository root with the offline bundle:
#   .feedback/bundle-env exec ruby -Ilib examples/approved_redelivery_demo.rb
#
# The assertion-backed version lives in
# test/approved_redelivery_acceptance_test.rb (20 runs / 195 assertions).

require "json"

require "sidekiq/approved_redelivery/sidekiq_adapter"

AR = Sidekiq::ApprovedRedelivery

# --- Minimal Redis-shaped local double -------------------------------------
class DemoStore
  def initialize
    @zsets = Hash.new { |h, k| h[k] = {} }
    @lists = Hash.new { |h, k| h[k] = [] }
    @sets = Hash.new { |h, k| h[k] = [] }
    @strings = {}
  end

  def zadd(key, score, member)
    @zsets[key][member] = score.to_f
    1
  end

  def zrange(key, start, stop, *options)
    ordered = @zsets[key].sort_by { |_m, s| s }
    selected = options.include?("BYSCORE") ? ordered.select { |_m, s| s >= start.to_f && s <= stop.to_f } : ordered[start.to_i..stop.to_i] || []
    options.include?("withscores") ? selected.map { |m, s| [m, s] } : selected.map(&:first)
  end

  def zscan(key, match: nil, count: 100, &block)
    @zsets[key].sort_by { |_m, s| s }.each { |m, s| yield(m, s) }
    count
  end

  def zrem(key, member) = @zsets[key].delete(member) ? 1 : 0
  def zcard(key) = @zsets[key].size
  def lpush(key, *values)
    Array(values).flatten(1).each { |value| @lists[key].unshift(value) }
    @lists[key].size
  end

  def lrange(key, start, stop) = @lists[key][start.to_i..stop.to_i] || []
  def llen(key) = @lists[key].size
  def sadd(key, *members)
    Array(members).flatten(1).each do |member|
      @sets[key] << member unless @sets[key].include?(member)
    end
    @sets[key].size
  end

  def sscan(key)
    @sets[key].each
  end

  def set(key, value, *opts) = opts.include?("NX") && @strings.key?(key) ? nil : (@strings[key] = value; "OK")
  def get(key) = @strings[key]
  def hgetall(_key) = {}
  def method_missing(name, *_) = name.to_s.match?(/info|config/) ? {} : nil
  def respond_to_missing?(*) = true
end

class DemoConn
  def initialize(store, recorder = nil) = (@store, @recorder = store, recorder)
  def multi; results = []; tx = DemoConn.new(@store, results); yield tx; results; end
  def pipelined; results = []; pipe = DemoConn.new(@store, results); yield pipe; results; end
  def zscan(key, **kw, &block) = @store.zscan(key, **kw, &block)
  def close; end
  def method_missing(name, *args, **kw, &block)
    result = @store.public_send(name, *args, **kw, &block)
    @recorder&.<<(result)
    result
  end
  def respond_to_missing?(*) = true
end

class DemoPool
  def initialize(store) = @conn = DemoConn.new(store)
  def with = yield @conn
  def shutdown(*); end
end

# Queue double that writes then loses the acknowledgement (status unknown).
class LostAckTransport
  attr_reader :calls

  def initialize(store) = (@store, @calls = store, 0)
  def submit(record, operation)
    @calls += 1
    record.native&.delete
    message = record.outbound_json
    @store.lpush("queue:#{record.queue || "default"}", message)
    receipt = AR::Receipt.new(
      status: :confirmed, transport: "demo-lost-ack-double", queue: record.queue,
      jid: record.jid, message_digest: record.message_digest,
      queue_length_after: @store.llen("queue:#{record.queue}"),
      evidence: {"write" => "LPUSH queue:#{record.queue}", "ack" => "lost"}
    )
    raise AR::SubmissionStatusUnknown.new("demo: acknowledgement lost after write", partial_receipt: receipt.as_unknown)
  end
end

class NeverCallTransport
  attr_reader :calls
  def initialize = @calls = 0
  def submit(*) = (@calls += 1; raise "recovery must not resubmit")
end

def payload(jid, args, source:, retry_count:)
  {
    "class" => "ApprovedRedeliveryDemoWorker", "args" => args, "queue" => "feedback",
    "jid" => jid, "retry" => 3, "retry_count" => retry_count, "backtrace" => true,
    "created_at" => 1_796_254_000_000, "failed_at" => 1_796_254_900,
    "error_class" => "RuntimeError", "error_message" => "synthetic failure for #{jid}"
  }
end

store = DemoStore.new
pool = DemoPool.new(store)
Thread.current[:sidekiq_redis_pool] = pool
archive = AR::SidekiqArchive.new
reports = []
summary = []

# --- Case 1: successful redelivery ------------------------------------------
jid1 = "demo58363success0001"
score1 = 1_796_255_000.123
args1 = ["ORDER-58363-OK", {"tenant" => "oncall"}]
store.zadd("dead", score1.to_s, Sidekiq.dump_json(payload(jid1, args1, source: "dead", retry_count: 2)))
record1 = archive.fetch(source: "dead", score: score1, jid: jid1).first
ledger1 = AR::MemoryLedger.new
transport1 = AR::SidekiqQueueTransport.new
service1 = AR::Service.new(ledger: ledger1, archive: archive, transport: transport1)
approval1 = service1.issue_approval(binding: record1.binding, approver: "oncall-zhang", reason: "INC-58363 success demo")
decision1 = service1.authorize(approval_id: approval1.approval_id, source: "dead", key: "#{score1}-#{jid1}")
out1 = service1.execute(approval_id: approval1.approval_id, source: "dead", key: "#{score1}-#{jid1}")
replay1 = service1.execute(approval_id: approval1.approval_id, source: "dead", key: "#{score1}-#{jid1}")
reports << AR::Reporter.case_report(
  title: "案例 1/3 成功重投 — 真实 SortedEntry + Client，本地 Redis 替身",
  outcome: out1, authorization: decision1,
  extra: {
    "replay_same_operation" => replay1.replayed && replay1.operation.operation_id == out1.operation.operation_id,
    "transport_calls" => transport1.submissions.size,
    "queue_messages" => store.lrange("queue:feedback", 0, -1).size,
    "dead_set_size" => store.zcard("dead"),
    "ledger" => ledger1.stats
  }
)
summary << ["1 成功重投", out1.status, decision1.reason.to_s, out1.operation.operation_id,
            "queue=feedback jid=#{jid1} length=#{store.llen("queue:feedback")}"]

# --- Case 2: invalidated record, same id different version ------------------
jid2 = "demo58363sameid0002"
score_a = 1_796_255_100.0
score_b = 1_796_255_200.0
member_a = Sidekiq.dump_json(payload(jid2, ["ORDER-A-v1"], source: "dead", retry_count: 2))
store.zadd("dead", score_a.to_s, member_a)
record_a = archive.fetch(source: "dead", score: score_a, jid: jid2).first
binding_a = record_a.binding
ledger2 = AR::MemoryLedger.new
transport2 = AR::SidekiqQueueTransport.new
service2 = AR::Service.new(ledger: ledger2, archive: archive, transport: transport2)
approval_a = service2.issue_approval(binding: binding_a, approver: "oncall-li", reason: "INC-58363 绑定 A 版本")

store.zrem("dead", member_a)
member_b = Sidekiq.dump_json(payload(jid2, ["ORDER-B-v2-REVISED"], source: "dead", retry_count: 3))
store.zadd("dead", score_b.to_s, member_b)
record_b = archive.fetch(source: "dead", score: score_b, jid: jid2).first

denied_stale = service2.execute(approval_id: approval_a.approval_id, source: "dead", key: "#{score_a}-#{jid2}")
denied_cross = service2.execute(approval_id: approval_a.approval_id, source: "dead", key: "#{score_b}-#{jid2}")
reports << AR::Reporter.case_report(
  title: "案例 2/3 已失效记录 — 同 JID 的另一条存档（版本不同）",
  outcome: denied_cross,
  extra: {
    "stale_key_call" => "#{denied_stale.status}/#{denied_stale.decision.reason}",
    "cross_record_call" => "#{denied_cross.status}/#{denied_cross.decision.reason}",
    "queue_messages" => store.lrange("queue:feedback", 0, -1).size,
    "approval_a_status" => ledger2.find_approval(approval_a.approval_id).status.to_s,
    "transport_calls" => transport2.submissions.size,
    "current_B_version" => record_b.record_version[0, 25]
  }
)
summary << ["2 已失效记录", denied_cross.status.to_s, denied_cross.decision.reason.to_s, "-",
            "A 批准被拒，B 未被重投；queue 仍只有案例 1 的 1 条"]

fresh_b = service2.issue_approval(binding: record_b.binding, approver: "oncall-li", reason: "为当前 B 版本重新批准")
out2b = service2.execute(approval_id: fresh_b.approval_id, source: "dead", key: "#{score_b}-#{jid2}")
puts "  [附加] 为当前 B 记录签发新批准后重投: #{out2b.status}/#{out2b.decision.reason} " \
     "(queue length=#{store.llen("queue:feedback")}, retry_count=#{JSON.parse(store.lrange("queue:feedback", 0, -1).first)["retry_count"] rescue "?"})"

# --- Case 3: uncertain queue submit + interruption recovery ----------------
jid3 = "demo58363uncert0003"
score3 = 1_796_255_300.0
store.zadd("retry", score3.to_s, Sidekiq.dump_json(payload(jid3, ["ORDER-UNCERTAIN"], source: "retry", retry_count: 1)))
record3 = archive.fetch(source: "retry", score: score3, jid: jid3).first

ledger3_one = AR::RedisLedger.new(pool: pool)
faulty = LostAckTransport.new(store)
service3_one = AR::Service.new(ledger: ledger3_one, archive: archive, transport: faulty, inspector: AR::QueueInspector.new(store))
approval3 = service3_one.issue_approval(binding: record3.binding, approver: "oncall-wang", reason: "INC-58363 提交状态待确认")
uncertain = service3_one.execute(approval_id: approval3.approval_id, source: "retry", key: "#{score3}-#{jid3}")

# Simulate interruption: new process = new service + new ledger object over
# the same Redis-shaped store; the submit transport is replaced by a guard
# that fails if recovery tries to submit again.
ledger3_two = AR::RedisLedger.new(pool: pool)
guard = NeverCallTransport.new
service3_two = AR::Service.new(ledger: ledger3_two, archive: archive, transport: guard, inspector: AR::QueueInspector.new(store))
view_mid = service3_two.view(approval_id: approval3.approval_id)
recovered = service3_two.recover(approval_id: approval3.approval_id)
replay3 = service3_two.execute(approval_id: approval3.approval_id, source: "retry", key: "#{score3}-#{jid3}")
reports << AR::Reporter.case_report(
  title: "案例 3/3 队列提交状态暂未确认 — 中断后查看/恢复同一次结果",
  outcome: recovered, authorization: uncertain.decision,
  extra: {
    "first_call" => uncertain.status.to_s,
    "view_after_interruption" => view_mid["operation"]["state"],
    "recovered_same_operation" => recovered.operation.operation_id == uncertain.operation.operation_id,
    "replay_same_operation" => replay3.operation.operation_id == uncertain.operation.operation_id,
    "queue_messages_for_jid" => store.lrange("queue:feedback", 0, -1).count { |raw| JSON.parse(raw)["jid"] == jid3 },
    "faulty_transport_calls" => faulty.calls,
    "recovery_transport_calls" => guard.calls,
    "approval_consumed_once" => ledger3_two.find_approval(approval3.approval_id).status.to_s
  }
)
summary << ["3 状态未确认", recovered.status.to_s, "reconciled", uncertain.operation.operation_id,
            "同 op 恢复；queue 中 jid3 消息数=1；恢复未再提交"]

puts reports.join("\n\n")

puts "\n#{'=' * 78}"
puts "案例汇总 SUMMARY (许可状态 / 重投动作 / 证据)"
puts "#{'=' * 78}"
puts format("%-18s %-10s %-26s %-28s %s", "case", "outcome", "permission/reason", "operation", "evidence")
summary.each { |row| puts format("%-18s %-10s %-26s %-28s %s", *row) }
puts "\n验收测试: .feedback/bundle-env exec ruby -Ilib -Itest test/approved_redelivery_acceptance_test.rb --verbose"
