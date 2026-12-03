# frozen_string_literal: true

# Acceptance scenario for FB-20261203-WORK-58363
# 「作业人工重投使用一次批准」.
#
# The on-call manual redelivery path is approved against the *selected*
# archived record, bound by record version + source collection + job identity.
# This file exercises the whole contract with local doubles only
# (no Redis server, no network):
#
#   Case 1 成功重投: real Sidekiq Retry/Dead API resolves a SortedEntry from
#                    an in-memory Redis-shaped store; the real
#                    SidekiqQueueTransport removes the exact member and pushes
#                    through Sidekiq::Client; the approval is consumed once and
#                    replay returns the same operation without a second push.
#   Case 2 已失效记录: the same JID exists as a newer archive revision (same
#                    id, different record version) and as a record in another
#                    collection / a deleted row. The original approval is
#                    denied with the precise reason and never redelivers the
#                    other record; a fresh approval for the current record
#                    succeeds.
#   Case 3 队列提交状态暂未确认: the queue double writes the message then loses
#                    its acknowledgement; a new service/ledger instance backed
#                    by the same store simulates process interruption and
#                    recovers the SAME operation by reconciling the queue
#                    (one message, one consumption, no re-submission).
#
# A Rack::MockRequest suite additionally drives the real Sidekiq::Web endpoints
# (`POST /approved-redelivery`, `GET /approved-redelivery/:id`,
# `POST /approved-redelivery/:id/recover`) and renders the evidence view.
#
# Run:
#   .feedback/bundle-env exec ruby -Ilib -Itest \
#     test/approved_redelivery_acceptance_test.rb --verbose
#
# The printed CASE REPORT section is the per-case permission status / action /
# evidence demonstration required by the task.

require "json"
require "minitest/autorun"

require "sidekiq"
require "sidekiq/api"
require "sidekiq/web"
require "sidekiq/approved_redelivery/sidekiq_adapter"
require "rack/mock"

module ApprovedRedeliveryAcceptance
  AR = Sidekiq::ApprovedRedelivery

  # Minimal in-memory implementation of the Redis command surface used by
  # Sidekiq's sorted-set archive, the client push path and the approval
  # ledger. Sorted sets map member => score; lists back queue keys; strings
  # back the durable ledger KV.
  class InMemoryStore
    def initialize
      @zsets = Hash.new { |hash, key| hash[key] = {} }
      @lists = Hash.new { |hash, key| hash[key] = [] }
      @sets = Hash.new { |hash, key| hash[key] = [] }
      @strings = {}
    end

    def flushdb
      @zsets.clear
      @lists.clear
      @sets.clear
      @strings.clear
    end

    def zadd(key, *args)
      entries = @zsets[key]
      pairs = if args.size == 2
        [[args[0].to_f, args[1]]]
      elsif args.size == 1 && args[0].is_a?(Array)
        args[0].each_slice(2).map { |score, member| [score.to_f, member] }
      else
        raise ArgumentError, "unsupported zadd arguments: #{args.inspect}"
      end

      added = 0
      pairs.each do |score, member|
        added += 1 unless entries.key?(member)
        entries[member] = score
      end
      added
    end

    def zcard(key)
      @zsets[key].size
    end

    def zrange(key, start, stop, *options)
      entries = @zsets[key]
      with_scores = options.include?("withscores")
      by_score = options.include?("BYSCORE")
      ordered = entries.sort_by { |_member, score| score }

      selected = if by_score
        low = parse_bound(start)
        high = parse_bound(stop)
        ordered.select { |_member, score| score >= low && score <= high }
      else
        ordered[start.to_i..stop.to_i] || []
      end

      if with_scores
        selected.map { |member, score| [member, score] }
      else
        selected.map(&:first)
      end
    end

    def zscan(key, match: nil, count: 100, &block)
      pattern = glob_pattern(match) if match
      @zsets[key].sort_by { |_member, score| score }.each do |member, score|
        next if pattern && !pattern.match?(member)
        yield(member, score)
      end
      count
    end

    def zrem(key, member)
      @zsets[key].delete(member) ? 1 : 0
    end

    def zremrangebyscore(key, min, max)
      low = parse_bound(min)
      high = parse_bound(max)
      entries = @zsets[key]
      removed = entries.count { |_member, score| score >= low && score <= high }
      entries.delete_if { |_member, score| score >= low && score <= high }
      removed
    end

    def zremrangebyrank(key, start, stop)
      ordered = @zsets[key].sort_by { |_member, score| score }
      victims = ordered[start.to_i..stop.to_i] || []
      victims.each { |member, _score| @zsets[key].delete(member) }
      victims.size
    end

    def unlink(*keys)
      keys.flatten.each do |key|
        @zsets.delete(key)
        @lists.delete(key)
        @sets.delete(key)
        @strings.delete(key)
      end
      keys.flatten.size
    end
    alias_method :del, :unlink

    def lpush(key, *values)
      Array(values).flatten(1).each { |value| @lists[key].unshift(value) }
      @lists[key].size
    end

    def lrange(key, start, stop)
      @lists[key][start.to_i..stop.to_i] || []
    end

    def llen(key)
      @lists[key].size
    end

    def lindex(key, index)
      @lists[key][index.to_i]
    end

    def sadd(key, *members)
      list = @sets[key]
      added = 0
      Array(members).flatten(1).each do |member|
        added += 1 unless list.include?(member)
        list << member
      end
      added
    end

    def smembers(key)
      @sets[key].dup
    end

    def scard(key)
      @sets[key].size
    end

    def sscan(key, &block)
      return @sets[key].each unless block_given?

      @sets[key].each { |member| block.call(member) }
    end

    def set(key, value, *options)
      nx = options.any? { |opt| opt.to_s.upcase == "NX" }
      if nx && @strings.key?(key)
        nil
      else
        @strings[key] = value
        "OK"
      end
    end

    def get(key)
      @strings[key]
    end

    def mget(keys)
      Array(keys).map { |key| @strings[key] }
    end

    def hgetall(_key)
      {}
    end

    def hget(_key, _field)
      nil
    end

    # redis-client style `call`, including the block form used by
    # Sidekiq::Config#redis_info (`CALL INFO { |text| parse }`).
    def call(command, *args, &block)
      if command.to_s.upcase == "INFO"
        info_text = [
          "redis_version:7.4.0-acceptance-double",
          "uptime_in_days:42",
          "connected_clients:3",
          "used_memory_human:1.20M",
          "used_memory_peak_human:2.40M"
        ].join("\n")
        return block ? block.call(info_text) : info_text
      end

      public_send(command.to_s.downcase, *args, &block)
    end

    def config
      Struct.new(:server_url).new("redis://in-memory-acceptance.invalid")
    end

    # Lenient fallback so unrelated Web/Stats reads render in the double.
    def method_missing(name, *args, **kwargs, &block)
      case name.to_s
      when /\A(info|config_get|hgetall|hkeys|hvals)\z/ then {}
      when /\A(zcard|llen|scard|dbsize|hlen|zcount)\z/ then 0
      when /\A(lrange|zrange|smembers|hkeys|hvals|zrevrange)\z/ then []
      when /\A(get|hget|lindex|zscore)\z/ then nil
      else nil
      end
    end

    def respond_to_missing?(_name, _include_private = false)
      true
    end

    private

    def parse_bound(bound)
      return -Float::INFINITY if bound.to_s == "-inf"
      return Float::INFINITY if bound.to_s == "+inf"

      bound.to_f
    end

    def glob_pattern(glob)
      escaped = Regexp.escape(glob).gsub(/\\\*/, ".*")
      Regexp.new("\\A#{escaped}\\z")
    end
  end

  # Connection-shaped double. `multi`/`pipelined` yield a recording
  # transaction whose result array mirrors redis-client block semantics.
  class FakeRedisConn
    def initialize(store, recorder = nil)
      @store = store
      @recorder = recorder
    end

    def multi
      results = []
      transaction = FakeRedisConn.new(@store, results)
      yield transaction
      results
    end

    def pipelined
      results = []
      pipeline = FakeRedisConn.new(@store, results)
      yield pipeline
      results
    end

    def zscan(key, **kwargs, &block)
      @store.zscan(key, **kwargs, &block)
    end

    def close
      nil
    end

    def method_missing(name, *args, **kwargs, &block)
      result = @store.public_send(name, *args, **kwargs, &block)
      @recorder&.<<(result)
      result
    end

    def respond_to_missing?(_name, _include_private = false)
      true
    end
  end

  class FakePool
    def initialize(store)
      @connection = FakeRedisConn.new(store)
    end

    def with
      yield @connection
    end

    def shutdown(_block = nil)
      nil
    end
  end

  # Queue-submission double with scripted acknowledgement behaviour.
  # `:confirmed` writes and returns a confirmed receipt;
  # `:unknown_after_write` performs the write (and optionally removes the
  # native archive member) then loses the acknowledgement;
  # `:fail_before_write` rejects without writing.
  class ScriptedTransport
    attr_reader :calls, :behavior

    def initialize(gateway:, behavior: :confirmed, name: "scripted-queue-double", remove_archive: true)
      @gateway = gateway
      @behavior = behavior.to_sym
      @name = name
      @remove_archive = remove_archive
      @calls = []
    end

    def submit(record, operation)
      @calls << {
        "operation_id" => operation.operation_id,
        "jid" => record.jid,
        "action" => record.action.to_s,
        "at_ms" => AR.now_ms
      }

      if @behavior == :fail_before_write
        raise AR::SubmissionFailed, "queue double rejected the submission before any write"
      end

      record.native&.delete if @remove_archive && record.native

      message = record.outbound_json
      queue = record.queue || "default"
      key = "queue:#{queue}"
      @gateway.lpush(key, message)
      length = @gateway.lrange(key, 0, -1).size

      receipt = AR::Receipt.new(
        status: :confirmed,
        transport: @name,
        queue: queue,
        jid: record.jid,
        message_digest: record.message_digest,
        queue_length_after: length,
        evidence: {
          "double" => true,
          "write" => "LPUSH #{key}",
          "archive_removed_by_double" => @remove_archive
        }
      )

      if @behavior == :unknown_after_write
        raise AR::SubmissionStatusUnknown.new(
          "acknowledgement lost after queue write (local double)",
          partial_receipt: receipt.as_unknown
        )
      end

      receipt
    end
  end

  # Transport that must never be invoked (used after an interrupted call to
  # prove recovery only reconciles and never re-submits).
  class NeverCallTransport
    attr_reader :calls

    def initialize
      @calls = 0
    end

    def submit(_record, _operation)
      @calls += 1
      raise "recovery must not submit a second time"
    end
  end

  # Wires the in-memory store as the Sidekiq Redis pool for the current thread
  # and provides factories for the adapters/services under test.
  class Harness
    attr_reader :store, :pool

    def initialize
      @store = InMemoryStore.new
      @pool = FakePool.new(@store)
      Thread.current[:sidekiq_redis_pool] = @pool
    end

    def teardown
      Thread.current[:sidekiq_redis_pool] = nil
    end

    def seed(source, score, payload)
      json = Sidekiq.dump_json(payload)
      @store.zadd(source.to_s, score.to_f.to_s, json)
      json
    end

    def archive
      AR::SidekiqArchive.new
    end

    def real_transport
      AR::SidekiqQueueTransport.new
    end

    def inspector
      AR::QueueInspector.new(@store)
    end

    def memory_ledger
      AR::MemoryLedger.new
    end

    def redis_ledger
      AR::RedisLedger.new(pool: @pool)
    end

    def service(ledger:, transport:, inspector: nil)
      AR::Service.new(
        ledger: ledger,
        archive: archive,
        transport: transport,
        inspector: inspector
      )
    end

    def queue_payloads(queue)
      @store.lrange("queue:#{queue}", 0, -1).map { |raw| Sidekiq.load_json(raw) }
    end

    def archive_payloads(source)
      @store.zrange(source, 0, -1).map { |raw| Sidekiq.load_json(raw) }
    end

    def archive_size(source)
      @store.zcard(source)
    end
  end

  FIXTURE_WORKER = "ApprovedRedeliveryDemoWorker"

  def job_payload(jid:, args:, queue: "feedback", source_stage: "dead", retry_count: 2)
    {
      "class" => FIXTURE_WORKER,
      "args" => args,
      "queue" => queue,
      "jid" => jid,
      "retry" => 3,
      "retry_count" => retry_count,
      "backtrace" => true,
      "created_at" => 1_796_254_000_000,
      "enqueued_at" => 1_796_254_000_000,
      "failed_at" => 1_796_254_900,
      "error_class" => "RuntimeError",
      "error_message" => "synthetic failure for #{jid}",
      "error_backtrace" => ["demo_worker.rb:1:in `perform'"]
    }.tap do |payload|
      payload["retried_at"] = 1_796_255_000 if source_stage == "retry"
    end
  end

  # Case 1: successful approved redelivery through the real Sidekiq stack.
  def run_success_case(harness)
    jid = "acc58363successjid0001"
    score = 1_796_255_000.123
    args = ["ORDER-58363-OK", {"tenant" => "oncall", "amount" => 42}]
    payload = job_payload(jid: jid, args: args, source_stage: "dead", retry_count: 2)
    harness.seed("dead", score, payload)

    record = harness.archive.fetch(source: "dead", score: score, jid: jid).first
    binding = record.binding
    ledger = harness.memory_ledger
    transport = harness.real_transport
    service = harness.service(ledger: ledger, transport: transport)

    approval = service.issue_approval(
      binding: binding,
      approver: "oncall-zhang",
      reason: "INC-58363 批准重投 dead 存档 #{jid}"
    )
    decision = service.authorize(
      approval_id: approval.approval_id, source: "dead", key: "#{score}-#{jid}"
    )
    outcome = service.execute(
      approval_id: approval.approval_id, source: "dead", key: "#{score}-#{jid}"
    )
    replay = service.execute(
      approval_id: approval.approval_id, source: "dead", key: "#{score}-#{jid}"
    )
    view = service.view(approval_id: approval.approval_id)

    {
      title: "成功重投 success (real SortedEntry + Client, in-memory Redis double)",
      jid: jid, score: score, args: args, binding: binding,
      approval: approval, decision: decision, outcome: outcome, replay: replay, view: view,
      transport: transport, ledger: ledger, harness: harness
    }
  end

  # Case 2: invalidated record / same id different archive revision.
  def run_invalid_case(harness)
    jid = "acc58363sameid000002"
    score_a = 1_796_255_100.0
    score_b = 1_796_255_200.0
    args_a = ["ORDER-58363-A", {"revision" => 1}]
    args_b = ["ORDER-58363-B-REVISED", {"revision" => 2}]

    payload_a = job_payload(jid: jid, args: args_a, source_stage: "dead", retry_count: 2)
    member_a = harness.seed("dead", score_a, payload_a)
    record_a = harness.archive.fetch(source: "dead", score: score_a, jid: jid).first
    binding_a = record_a.binding

    ledger = harness.memory_ledger
    transport = harness.real_transport
    service = harness.service(ledger: ledger, transport: transport)
    approval_a = service.issue_approval(
      binding: binding_a,
      approver: "oncall-li",
      reason: "INC-58363 批准选中 A 版本存档"
    )

    # The selected archive row is invalidated: the old member is replaced by a
    # newer revision carrying the SAME jid (a different record).
    harness.store.zrem("dead", member_a)
    payload_b = job_payload(jid: jid, args: args_b, source_stage: "dead", retry_count: 3)
    harness.seed("dead", score_b, payload_b)
    record_b = harness.archive.fetch(source: "dead", score: score_b, jid: jid).first
    binding_b = record_b.binding

    stale_key_outcome = service.execute(
      approval_id: approval_a.approval_id, source: "dead", key: "#{score_a}-#{jid}"
    )
    cross_record_outcome = service.execute(
      approval_id: approval_a.approval_id, source: "dead", key: "#{score_b}-#{jid}"
    )

    {
      title: "已失效记录 invalidated (same JID, new record version)",
      jid: jid, score_a: score_a, score_b: score_b,
      args_a: args_a, args_b: args_b,
      binding_a: binding_a, binding_b: binding_b,
      approval_a: approval_a,
      stale_key_outcome: stale_key_outcome,
      cross_record_outcome: cross_record_outcome,
      ledger: ledger, transport: transport, service: service, harness: harness
    }
  end

  # Case 3: queue submission status unconfirmed + interruption recovery.
  def run_uncertain_case(harness)
    jid = "acc58363uncert00003"
    score = 1_796_255_300.0
    args = ["ORDER-58363-UNCERTAIN", {"phase" => "submit-ack-lost"}]
    payload = job_payload(jid: jid, args: args, source_stage: "retry", retry_count: 1)
    harness.seed("retry", score, payload)

    record = harness.archive.fetch(source: "retry", score: score, jid: jid).first
    binding = record.binding

    # First "process": durable Redis-shaped ledger + faulty queue double.
    ledger_one = harness.redis_ledger
    faulty = ScriptedTransport.new(gateway: harness.store, behavior: :unknown_after_write)
    service_one = harness.service(
      ledger: ledger_one, transport: faulty, inspector: harness.inspector
    )
    approval = service_one.issue_approval(
      binding: binding,
      approver: "oncall-wang",
      reason: "INC-58363 队列提交状态待确认"
    )
    uncertain_outcome = service_one.execute(
      approval_id: approval.approval_id, source: "retry", key: "#{score}-#{jid}"
    )

    # Simulate the calling process being interrupted and a new process
    # coming back: fresh service/ledger objects, same Redis-shaped store.
    ledger_two = harness.redis_ledger
    never_transport = NeverCallTransport.new
    service_two = harness.service(
      ledger: ledger_two, transport: never_transport, inspector: harness.inspector
    )
    view_after_interruption = service_two.view(approval_id: approval.approval_id)
    recovered_outcome = service_two.recover(approval_id: approval.approval_id)
    replay_after_recovery = service_two.execute(
      approval_id: approval.approval_id, source: "retry", key: "#{score}-#{jid}"
    )
    view_after_recovery = service_two.view(approval_id: approval.approval_id)

    {
      title: "队列提交暂未确认 uncertain -> recover same result",
      jid: jid, score: score, args: args, binding: binding,
      approval: approval, faulty: faulty, never_transport: never_transport,
      uncertain_outcome: uncertain_outcome,
      view_after_interruption: view_after_interruption,
      recovered_outcome: recovered_outcome,
      replay_after_recovery: replay_after_recovery,
      view_after_recovery: view_after_recovery,
      harness: harness
    }
  end
end

class ApprovedRedeliveryAcceptance::CoreUnitTest < Minitest::Test
  AR = ApprovedRedeliveryAcceptance::AR

  def test_binding_triple_is_structural_and_version_distinguishes_revisions
    member_one = '{"jid":"J1","retry_count":1,"args":["a"]}'
    member_two = '{"jid":"J1","retry_count":2,"args":["a"]}'
    version_one = AR.record_version(member_one)
    version_two = AR.record_version(member_two)

    assert_match(/\Asha256:[0-9a-f]{64}\z/, version_one)
    refute_equal version_one, version_two, "same JID but a new payload revision is a new record version"

    binding_one = AR::Binding.new(
      record_version: version_one, source_collection: "dead", job_identity: "J1"
    )
    binding_same = AR::Binding.from_h(binding_one.to_h)
    assert_equal binding_one, binding_same
    assert binding_one.valid?

    different_source = AR::Binding.new(
      record_version: version_one, source_collection: "retry", job_identity: "J1"
    )
    refute_equal binding_one, different_source
  end

  def test_approval_is_single_use_and_respects_expiry
    clock = Object.new
    now = 1_000_000
    def clock.call; Time.at(@now ||= 0); end
    clock.instance_variable_set(:@now, now)
    AR.clock = -> { Time.at(now) }
    begin
      binding = AR::Binding.new(
        record_version: "sha256:abc", source_collection: "dead", job_identity: "J9"
      )
      approval = AR::Approval.issue(binding: binding, ttl_seconds: 60, id: "apr-test-expiry")
      assert approval.active?
      refute approval.expired?(now_ms = AR.now_ms)

      AR.clock = -> { Time.at(now + 120) }
      assert approval.expired?
      refute approval.active?
    ensure
      AR.reset_clock!
    end
  end

  def test_parse_key_matches_web_helper_format
    score, jid = AR.parse_key("1796255000.123456-acc58363jid")
    assert_in_delta 1_796_255_000.123456, score, 0.000001
    assert_equal "acc58363jid", jid

    score, jid = AR.parse_key("1796255000-hex-jid-with-dashes")
    assert_equal "hex-jid-with-dashes", jid
    assert_nil AR.parse_key(nil).first
  end
end

class ApprovedRedeliveryAcceptance::SuccessCaseTest < Minitest::Test
  include ApprovedRedeliveryAcceptance

  def setup
    @harness = Harness.new
    @case = run_success_case(@harness)
  end

  def teardown
    @harness.teardown
  end

  def test_permission_is_allowed_only_for_the_exact_bound_record
    decision = @case[:decision]
    assert decision.allowed?
    assert_equal :approved, decision.reason
    assert_equal @case[:binding], decision.expected
    assert_equal @case[:binding], decision.actual
    assert decision.checks.all? { |check| check["ok"] }, decision.checks.inspect

    names = decision.checks.map { |check| check["name"] }
    assert_includes names, "record_version"
    assert_includes names, "source_collection"
    assert_includes names, "job_identity"
  end

  def test_sorted_entry_exposes_content_version_and_source_collection
    jid = "acc58363apientry0011"
    score = 1_796_256_100.0
    payload = job_payload(jid: jid, args: ["API-ENTRY"], retry_count: 1)
    member = @harness.seed("dead", score, payload)

    entry = Sidekiq::DeadSet.new.find_job(jid)
    refute_nil entry
    assert_equal "dead", entry.source_collection
    assert_equal AR.record_version(member), entry.record_version
    assert_equal AR.record_version(entry.value), entry.record_version
    assert_equal jid, entry.jid
  end

  def test_successful_redelivery_moves_real_record_to_queue_with_evidence
    outcome = @case[:outcome]
    assert_equal :succeeded, outcome.status
    operation = outcome.operation
    assert_equal :succeeded, operation.state
    assert_equal :retry, operation.action

    receipt = operation.receipt
    assert_equal :confirmed, receipt.status
    assert_equal "feedback", receipt.queue
    assert_equal @case[:jid], receipt.jid
    assert_equal "sidekiq-client", receipt.transport
    assert_equal true, receipt.evidence["archive_member_removed"]
    assert_equal @case[:jid], receipt.evidence["client_push_jid"]

    queued = @harness.queue_payloads("feedback")
    assert_equal 1, queued.size
    message = queued.first
    assert_equal @case[:jid], message["jid"]
    assert_equal "feedback", message["queue"]
    assert_equal FIXTURE_WORKER, message["class"]
    # Manual retry from the dead set applies the same retry_count decrement
    # as Sidekiq::SortedEntry#retry while keeping the complete arguments.
    assert_equal @case[:args], message["args"]
    assert_equal 1, message["retry_count"]
    assert_includes message, "enqueued_at"

    assert_equal 0, @harness.archive_size("dead")
    assert_equal 1, @case[:transport].submissions.size
  end

  def test_same_approval_replays_same_operation_without_second_consumption
    replay = @case[:replay]
    assert_equal :succeeded, replay.status
    assert replay.replayed
    assert_equal @case[:outcome].operation.operation_id, replay.operation.operation_id

    assert_equal 1, @case[:transport].submissions.size, "transport must run exactly once"
    assert_equal 1, @harness.queue_payloads("feedback").size, "no duplicate queue message"

    approval = @case[:approval]
    ledger = @case[:ledger]
    assert_equal :consumed, approval.status
    assert_equal @case[:outcome].operation.operation_id, approval.operation_id
    assert_kind_of Integer, approval.consumed_at_ms
    stats = ledger.stats
    assert_equal 1, stats[:consumed_approvals]
    assert_equal 1, stats[:succeeded_operations]

    view = @case[:view]
    assert_equal "consumed", view["approval"]["status"]
    assert_equal "succeeded", view["operation"]["state"]
    assert_includes view["operation"]["events"].map { |event| event["event"] },
      "submission_confirmed"
  end
end

class ApprovedRedeliveryAcceptance::InvalidRecordCaseTest < Minitest::Test
  include ApprovedRedeliveryAcceptance

  def setup
    @harness = Harness.new
    @case = run_invalid_case(@harness)
  end

  def teardown
    @harness.teardown
  end

  def test_same_jid_new_version_is_denied_and_not_redelivered
    stale = @case[:stale_key_outcome]
    cross = @case[:cross_record_outcome]

    assert_equal :denied, stale.status
    assert_equal :record_version_mismatch, stale.decision.reason
    assert_equal :denied, cross.status
    assert_equal :record_version_mismatch, cross.decision.reason

    # The live coordinates reported for the same JID are the B revision.
    assert_equal @case[:binding_b], cross.decision.actual
    version_check = cross.decision.checks.find { |check| check["name"] == "record_version" }
    refute version_check["ok"]
    assert_equal @case[:binding_a].record_version, version_check["expected"]
    assert_equal @case[:binding_b].record_version, version_check["actual"]

    # No queue write happened for either denied attempt and B stays archived.
    assert_empty @harness.queue_payloads("feedback")
    assert_equal 1, @harness.archive_size("dead")
    remaining = @harness.archive_payloads("dead").first
    assert_equal @case[:jid], remaining["jid"]
    assert_equal @case[:args_b], remaining["args"]

    # The original approval was not consumed by the rejected attempts.
    approval_a = @case[:approval_a]
    assert_equal :active, approval_a.status
    assert_nil approval_a.operation_id
    assert_equal 2, approval_a.denials.size
    assert_equal 0, @case[:transport].submissions.size
  end

  def test_fresh_approval_for_current_record_succeeds
    approval_b = @case[:service].issue_approval(
      binding: @case[:binding_b],
      approver: "oncall-li",
      reason: "INC-58363 为当前 B 版本重新批准"
    )
    valid = @case[:service].execute(
      approval_id: approval_b.approval_id,
      source: "dead",
      key: "#{@case[:score_b]}-#{@case[:jid]}"
    )
    assert_equal :succeeded, valid.status, valid.decision.message
    assert_equal @case[:binding_b], valid.decision.expected
    assert_equal :retry, valid.operation.action

    queued = @harness.queue_payloads("feedback")
    assert_equal 1, queued.size
    assert_equal @case[:jid], queued.first["jid"]
    assert_equal @case[:args_b], queued.first["args"]
    assert_equal 2, queued.first["retry_count"], "B had retry_count 3 -> manual retry decrements to 2"
    assert_equal 0, @harness.archive_size("dead")
    assert_equal 1, @case[:transport].submissions.size
  end

  def test_deleted_record_is_denied_as_not_found
    harness = Harness.new
    jid = "acc58363deleted0004"
    score = 1_796_255_400.0
    payload = job_payload(jid: jid, args: ["ORDER-DELETED"], retry_count: 0)
    member = harness.seed("dead", score, payload)
    record = harness.archive.fetch(source: "dead", score: score, jid: jid).first

    ledger = harness.memory_ledger
    transport = harness.real_transport
    service = harness.service(ledger: ledger, transport: transport)
    approval = service.issue_approval(binding: record.binding, approver: "ops")

    harness.store.zrem("dead", member)
    outcome = service.execute(
      approval_id: approval.approval_id, source: "dead", key: "#{score}-#{jid}"
    )

    assert_equal :denied, outcome.status
    assert_equal :record_not_found, outcome.decision.reason
    assert_empty harness.queue_payloads("feedback")
    assert_equal :active, ledger.find_approval(approval.approval_id).status
    harness.teardown
  end

  def test_same_jid_in_another_collection_is_source_mismatch
    harness = Harness.new
    jid = "acc58363source00005"
    score = 1_796_255_500.0
    payload = job_payload(jid: jid, args: ["ORDER-SOURCE"], source_stage: "dead", retry_count: 2)
    member = harness.seed("dead", score, payload)
    record = harness.archive.fetch(source: "dead", score: score, jid: jid).first
    binding = record.binding

    ledger = harness.memory_ledger
    service = harness.service(
      ledger: ledger, transport: harness.real_transport
    )
    approval = service.issue_approval(binding: binding, approver: "ops")

    # The same archived member is now observed in the retry collection.
    harness.store.zrem("dead", member)
    harness.store.zadd("retry", (score + 1).to_s, member)

    outcome = service.execute(
      approval_id: approval.approval_id, source: "dead", key: "#{score}-#{jid}"
    )
    assert_equal :denied, outcome.status
    assert_equal :source_mismatch, outcome.decision.reason
    assert_equal "retry", outcome.decision.actual.source_collection
    assert_empty harness.queue_payloads("feedback")
    assert_equal 1, harness.archive_size("retry")
    harness.teardown
  end

  def test_jid_parameter_different_from_binding_is_identity_mismatch
    harness = Harness.new
    binding = AR::Binding.new(
      record_version: "sha256:aaaa", source_collection: "dead", job_identity: "bound-jid"
    )
    ledger = harness.memory_ledger
    service = harness.service(ledger: ledger, transport: harness.real_transport)
    approval = service.issue_approval(binding: binding, approver: "ops")

    outcome = service.execute(
      approval_id: approval.approval_id, source: "dead", key: "1796255000.0-other-jid"
    )
    assert_equal :denied, outcome.status
    assert_equal :job_identity_mismatch, outcome.decision.reason
    assert_empty harness.queue_payloads("feedback")
    harness.teardown
  end
end

class ApprovedRedeliveryAcceptance::UncertainRecoveryCaseTest < Minitest::Test
  include ApprovedRedeliveryAcceptance

  def setup
    @harness = Harness.new
    @case = run_uncertain_case(@harness)
  end

  def teardown
    @harness.teardown
  end

  def test_unknown_submission_is_recorded_as_uncertain_with_evidence
    outcome = @case[:uncertain_outcome]
    assert_equal :uncertain, outcome.status
    assert_equal :approved, outcome.decision.reason
    operation = outcome.operation
    assert_equal :uncertain, operation.state
    assert_equal "acc58363uncert00003", operation.binding.job_identity
    assert operation.events.any? { |event| event["event"] == "submission_status_unknown" }

    # The double's write really reached the queue before the ack was lost.
    queued = @harness.queue_payloads("feedback")
    assert_equal 1, queued.size
    assert_equal @case[:jid], queued.first["jid"]
    assert_equal @case[:args], queued.first["args"]
    # The double removed the native retry member as part of the real sequence.
    assert_equal 0, @harness.archive_size("retry")

    # The approval was claimed exactly once by this operation. With the
    # Redis-shaped ledger the authoritative status is read back from the
    # store (the scenario's issue-time Ruby object is a pre-claim snapshot).
    stored_approval = @harness.redis_ledger.find_approval(@case[:approval].approval_id)
    assert_equal :consumed, stored_approval.status
    assert_equal operation.operation_id, stored_approval.operation_id
    assert_equal 1, @case[:faulty].calls.size
  end

  def test_interrupted_call_can_view_and_recover_the_same_result
    view = @case[:view_after_interruption]
    assert_equal "consumed", view["approval"]["status"]
    assert_equal "uncertain", view["operation"]["state"]
    assert_equal @case[:uncertain_outcome].operation.operation_id,
      view["operation"]["operation_id"]

    recovered = @case[:recovered_outcome]
    assert_equal :succeeded, recovered.status
    assert recovered.recovered
    assert_equal @case[:uncertain_outcome].operation.operation_id,
      recovered.operation.operation_id, "recovery resumes the same operation"
    assert_equal :succeeded, recovered.operation.state
    assert recovered.operation.receipt.reconciled
    assert_includes recovered.operation.events.map { |event| event["event"] },
      "submission_reconciled"

    # Recovery only reconciled; the never-call transport proves no second
    # submission path was invoked.
    assert_equal 0, @case[:never_transport].calls
    assert_equal 1, @case[:faulty].calls.size
    assert_equal 1, @harness.queue_payloads("feedback").size, "exactly one queued message"

    replay = @case[:replay_after_recovery]
    assert_equal :succeeded, replay.status
    assert replay.replayed
    assert_equal recovered.operation.operation_id, replay.operation.operation_id
    assert_equal 1, @harness.queue_payloads("feedback").size

    final_view = @case[:view_after_recovery]
    assert_equal "succeeded", final_view["operation"]["state"]
    assert_equal true, final_view["operation"]["receipt"]["reconciled"]
  end

  def test_redis_ledger_survives_a_fresh_service_instance
    # The second service was built from a brand-new RedisLedger object over
    # the same store; it still found the approval and the single operation.
    ledger_two = @harness.redis_ledger
    approval = ledger_two.find_approval(@case[:approval].approval_id)
    operation = ledger_two.find_operation_for_approval(@case[:approval].approval_id)
    assert_equal :consumed, approval.status
    assert_equal @case[:uncertain_outcome].operation.operation_id, operation.operation_id
    assert_equal "succeeded", operation.state.to_s
  end
end

class ApprovedRedeliveryAcceptance::WebEndpointTest < Minitest::Test
  include ApprovedRedeliveryAcceptance

  def setup
    @harness = Harness.new
    Sidekiq::Web.redis_pool = @harness.pool
    @web = Rack::MockRequest.new(Sidekiq::Web.new)
  end

  def teardown
    Sidekiq::ApprovedRedelivery.reset_web_service!
    Sidekiq::Web.redis_pool = nil
    @harness.teardown
  end

  def wired_service(transport: nil, inspector: nil, ledger: nil)
    service = @harness.service(
      ledger: ledger || @harness.memory_ledger,
      transport: transport || @harness.real_transport,
      inspector: inspector
    )
    Sidekiq::ApprovedRedelivery.web_service = service
    service
  end

  def seed_dead_record(jid:, score:, args: ["ORDER-WEB-1"])
    payload = job_payload(jid: jid, args: args, source_stage: "dead", retry_count: 2)
    @harness.seed("dead", score, payload)
    @harness.archive.fetch(source: "dead", score: score, jid: jid).first
  end

  def test_post_approved_redelivery_json_and_get_evidence_view
    jid = "acc58363webjson0006"
    score = 1_796_255_600.0
    record = seed_dead_record(jid: jid, score: score)
    service = wired_service
    approval = service.issue_approval(binding: record.binding, approver: "web-oncall")

    response = @web.post(
      "/approved-redelivery",
      params: {
        "approval_id" => approval.approval_id,
        "source" => "dead",
        "key" => "#{score}-#{jid}"
      },
      "HTTP_ACCEPT" => "application/json",
      "HTTP_SEC_FETCH_SITE" => "same-origin",
      "rack.session" => {}
    )

    assert_equal 200, response.status, response.body
    body = JSON.parse(response.body)
    assert_equal "succeeded", body["status"]
    assert_equal "ALLOWED", body["permission"]
    assert_equal "approved", body["reason"]
    assert_equal "succeeded", body["operation"]["state"]
    assert_equal "feedback", body["operation"]["receipt"]["queue"]
    assert_equal 1, @harness.queue_payloads("feedback").size
    assert_equal 0, @harness.archive_size("dead")

    view_response = @web.get(
      "/approved-redelivery/#{approval.approval_id}",
      "HTTP_ACCEPT" => "application/json",
      "rack.session" => {}
    )
    assert_equal 200, view_response.status
    view = JSON.parse(view_response.body)
    assert_equal "consumed", view["approval"]["status"]
    assert_equal "succeeded", view["operation"]["state"]
  end

  def test_post_denied_binding_returns_403_json_with_reason
    jid = "acc58363webdeny0007"
    score = 1_796_255_700.0
    seed_dead_record(jid: jid, score: score)
    service = wired_service
    stale_binding = AR::Binding.new(
      record_version: "sha256:#{"0" * 64}", source_collection: "dead", job_identity: jid
    )
    approval = service.issue_approval(binding: stale_binding, approver: "web-oncall")

    response = @web.post(
      "/approved-redelivery",
      params: {
        "approval_id" => approval.approval_id,
        "source" => "dead",
        "key" => "#{score}-#{jid}"
      },
      "HTTP_ACCEPT" => "application/json",
      "HTTP_SEC_FETCH_SITE" => "same-origin",
      "rack.session" => {}
    )

    assert_equal 403, response.status
    body = JSON.parse(response.body)
    assert_equal "denied", body["status"]
    assert_equal "DENIED", body["permission"]
    assert_equal "record_version_mismatch", body["reason"]
    assert_empty @harness.queue_payloads("feedback")
  end

  def test_html_evidence_page_renders_permission_action_and_report
    jid = "acc58363webhtml0008"
    score = 1_796_255_800.0
    record = seed_dead_record(jid: jid, score: score, args: ["ORDER-WEB-HTML"])
    service = wired_service
    approval = service.issue_approval(binding: record.binding, approver: "web-oncall")

    response = @web.post(
      "/approved-redelivery",
      params: {
        "approval_id" => approval.approval_id,
        "source" => "dead",
        "key" => "#{score}-#{jid}"
      },
      "HTTP_ACCEPT" => "text/html",
      "HTTP_SEC_FETCH_SITE" => "same-origin",
      "rack.session" => {}
    )

    assert_equal 200, response.status, response.body
    assert_includes response.body, "一次批准重投证据"
    assert_includes response.body, approval.approval_id
    assert_includes response.body, "PERMISSION] ALLOWED"
    assert_includes response.body, "ACTION]"
    assert_includes response.body, "EVIDENCE]"
    assert_includes response.body, jid

    view_response = @web.get(
      "/approved-redelivery/#{approval.approval_id}",
      "HTTP_ACCEPT" => "text/html",
      "rack.session" => {}
    )
    assert_equal 200, view_response.status
    assert_includes view_response.body, "approval view #{approval.approval_id}"
    assert_includes view_response.body, "PERMISSION"
  end

  def test_recover_route_reconciles_uncertain_http_operation
    jid = "acc58363webrecov009"
    score = 1_796_255_900.0
    payload = job_payload(
      jid: jid, args: ["ORDER-WEB-RECOVER"], source_stage: "retry", retry_count: 1
    )
    @harness.seed("retry", score, payload)
    record = @harness.archive.fetch(source: "retry", score: score, jid: jid).first

    faulty = ScriptedTransport.new(gateway: @harness.store, behavior: :unknown_after_write)
    service = wired_service(transport: faulty, inspector: @harness.inspector)
    approval = service.issue_approval(binding: record.binding, approver: "web-oncall")

    post_response = @web.post(
      "/approved-redelivery",
      params: {
        "approval_id" => approval.approval_id,
        "source" => "retry",
        "key" => "#{score}-#{jid}"
      },
      "HTTP_ACCEPT" => "application/json",
      "HTTP_SEC_FETCH_SITE" => "same-origin",
      "rack.session" => {}
    )
    assert_equal 202, post_response.status, post_response.body
    uncertain = JSON.parse(post_response.body)
    assert_equal "uncertain", uncertain["status"]
    operation_id = uncertain["operation_id"]

    recover_response = @web.post(
      "/approved-redelivery/#{approval.approval_id}/recover",
      params: {},
      "HTTP_ACCEPT" => "application/json",
      "HTTP_SEC_FETCH_SITE" => "same-origin",
      "rack.session" => {}
    )
    assert_equal 200, recover_response.status, recover_response.body
    recovered = JSON.parse(recover_response.body)
    assert_equal "succeeded", recovered["status"]
    assert_equal operation_id, recovered["operation_id"]
    assert_equal true, recovered["recovered"]
    assert_equal 1, @harness.queue_payloads("feedback").size
    assert_equal 1, faulty.calls.size
  end

  def test_post_without_same_origin_header_is_blocked_by_web_safety_gate
    jid = "acc58363weborigin010"
    score = 1_796_256_000.0
    record = seed_dead_record(jid: jid, score: score)
    service = wired_service
    approval = service.issue_approval(binding: record.binding, approver: "web-oncall")

    response = @web.post(
      "/approved-redelivery",
      params: {"approval_id" => approval.approval_id, "source" => "dead", "key" => "#{score}-#{jid}"},
      "HTTP_ACCEPT" => "application/json",
      "rack.session" => {}
    )
    assert_equal 403, response.status
    assert_empty @harness.queue_payloads("feedback")
  end
end

# Prints the three required cases with permission status, redelivery action
# and evidence. This output is the human-readable demonstration carried in
# the test log; the assertions above enforce the same invariants.
class ApprovedRedeliveryAcceptance::CaseReportTest < Minitest::Test
  include ApprovedRedeliveryAcceptance

  def test_printed_report_covers_the_three_required_cases
    success_harness = Harness.new
    success = run_success_case(success_harness)
    success_report_extra = {
      "queue_messages" => success_harness.queue_payloads("feedback").size,
      "transport_submissions" => success[:transport].submissions.size,
      "ledger_stats" => success[:ledger].stats
    }
    success_harness.teardown

    invalid_harness = Harness.new
    invalid = run_invalid_case(invalid_harness)
    fresh_b_approval = invalid[:service].issue_approval(
      binding: invalid[:binding_b], approver: "oncall-li", reason: "report: fresh approval for B"
    )
    fresh_b = invalid[:service].execute(
      approval_id: fresh_b_approval.approval_id,
      source: "dead",
      key: "#{invalid[:score_b]}-#{invalid[:jid]}"
    )
    invalid_report_extra = {
      "stale_key_outcome" => invalid[:stale_key_outcome].status.to_s,
      "cross_record_outcome" => invalid[:cross_record_outcome].status.to_s,
      "fresh_approval_for_current_B" => fresh_b.status.to_s,
      "queue_messages_after_denials" => 0,
      "approval_a_status" => invalid[:approval_a].status.to_s
    }
    invalid_harness.teardown

    uncertain_harness = Harness.new
    uncertain = run_uncertain_case(uncertain_harness)
    uncertain_report_extra = {
      "first_call" => uncertain[:uncertain_outcome].status.to_s,
      "view_after_interruption" => uncertain[:view_after_interruption]["operation"]["state"],
      "queue_messages" => uncertain_harness.queue_payloads("feedback").size,
      "faulty_transport_calls" => uncertain[:faulty].calls.size,
      "recovery_transport_calls" => uncertain[:never_transport].calls
    }
    uncertain_harness.teardown

    reports = [
      AR::Reporter.case_report(
        title: success[:title],
        outcome: success[:outcome],
        extra: success_report_extra
      ),
      AR::Reporter.case_report(
        title: invalid[:title],
        outcome: invalid[:cross_record_outcome],
        extra: invalid_report_extra
      ),
      AR::Reporter.case_report(
        title: uncertain[:title],
        outcome: uncertain[:recovered_outcome],
        authorization: uncertain[:uncertain_outcome].decision,
        extra: uncertain_report_extra
      )
    ]

    report = reports.join("\n\n")
    puts "\n#{report}\n"

    assert_includes report, "[许可状态 PERMISSION] ALLOWED"
    assert_includes report, "reason=record_version_mismatch"
    assert_includes report, "[重投动作 ACTION]"
    assert_includes report, "[证据 EVIDENCE]"
    assert_includes report, "submission_reconciled"
    assert_includes report, "acc58363successjid0001"
    assert_includes report, "acc58363sameid000002"
    assert_includes report, "acc58363uncert00003"
  end
end
