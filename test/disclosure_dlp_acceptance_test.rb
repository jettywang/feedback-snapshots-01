# frozen_string_literal: true

# Acceptance scenario for FB-20261203-WORK-58362 / FB-20261123-SEC-JW-264.
#
# Walks one sensitive job from its first failure through every retry stage
# into the dead set using in-memory doubles (no Redis server, no network):
#
#   * the real Sidekiq::Processor entry point drives the real middleware /
#     JobRetry / Config error-handler paths;
#   * an in-memory Redis-compatible sorted-set/list store backs the retry
#     and dead sets and the API reads (Sidekiq::RetrySet / DeadSet / JobRecord);
#   * an approved internal observer collects raw diagnostics (the fictional
#     marker may remain there);
#   * a public summary handler collects the shareable, jid-and-stage linked
#     forensic records;
#   * a second, plain exception without sensitive fields proves normal
#     messages and backtraces pass through unchanged.
#
# Run:
#   .feedback/bundle-env exec ruby -Ilib -Itest test/disclosure_dlp_acceptance_test.rb --verbose

require "stringio"
require "logger"
require "minitest/autorun"

require "sidekiq"
require "sidekiq/api"
require "sidekiq/processor"
require "sidekiq/job_retry"
require "sidekiq/disclosure"

module DlpAcceptance
  # Minimal in-memory implementation of the Redis command surface used by
  # Sidekiq's retry/dead flow and the Data API. Scores are floats, sorted
  # sets map member => score, lists back the queue push path.
  class InMemoryStore
    def initialize
      @zsets = Hash.new { |hash, key| hash[key] = {} }
      @lists = Hash.new { |hash, key| hash[key] = [] }
      @sets = Hash.new { |hash, key| hash[key] = [] }
    end

    def flushdb
      @zsets.clear
      @lists.clear
      @sets.clear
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

  # Connection-shaped double. Command calls are forwarded to the store;
  # +multi+ / +pipelined+ yield a recording transaction whose result array
  # mirrors redis-client's block semantics.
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

  class FakeUnitOfWork
    attr_reader :job, :queue_name, :ack_count

    def initialize(job, queue_name)
      @job = job
      @queue_name = queue_name
      @ack_count = 0
    end

    def acknowledge
      @ack_count += 1
    end

    def requeue
      nil
    end
  end

  # Shared harness wiring a real Sidekiq Config/Capsule/Processor to the
  # in-memory store and collecting the three evidence channels.
  class Harness
    attr_reader :store, :cfg, :policy, :log_output, :public_ledger,
      :internal_ledger, :death_observations, :processor, :uows

    def initialize
      @store = InMemoryStore.new
      @pool = FakePool.new(@store)
      Thread.current[:sidekiq_redis_pool] = @pool
      @uows = []

      @log_output = StringIO.new
      logger = ::Logger.new(@log_output)
      logger.level = Logger::DEBUG
      logger.formatter = Sidekiq::Logger::Formatters::Pretty.new

      @previous_policy = Sidekiq::Disclosure.policy
      @previous_global_disclosure = Sidekiq.default_configuration[:disclosure]
      @policy = Sidekiq::Disclosure::Policy.new
      Sidekiq::Disclosure.policy = @policy
      Sidekiq.default_configuration[:disclosure] = @policy

      @cfg = Sidekiq::Config.new
      @cfg.logger = logger
      @cfg.logger.level = Logger::DEBUG
      @cfg[:disclosure] = @policy

      @public_ledger = Sidekiq::Disclosure::Ledger.new
      @internal_ledger = Sidekiq::Disclosure::Ledger.new
      @death_observations = []

      @summary_handler = ->(summary) { @public_ledger << summary }
      @observer_handler = ->(exception, context, _config) {
        @internal_ledger << Sidekiq::Disclosure::Diagnostic.build(exception, context)
      }
      @death_handler = ->(job, exception) {
        @death_observations << {job: job, exception: exception}
      }

      @cfg.public_summary_handlers << @summary_handler
      @cfg.error_handlers << @observer_handler
      @cfg.death_handlers << @death_handler

      capsule = Sidekiq::Capsule.new("feedback", @cfg)
      @processor = Sidekiq::Processor.new(capsule)
    end

    # Drive one real Processor#process entry with a fake unit of work. The
    # Processor re-raises the original job exception after reporting it.
    def process_once(payload, queue = "feedback")
      uow = FakeUnitOfWork.new(payload, queue)
      @uows << uow
      @processor.send(:process, uow)
      nil
    rescue => exception
      exception
    end

    def retry_set
      Sidekiq::RetrySet.new
    end

    def dead_set
      Sidekiq::DeadSet.new
    end

    def log_text
      @log_output.string
    end

    def teardown
      @cfg.public_summary_handlers.delete(@summary_handler)
      @cfg.error_handlers.delete(@observer_handler)
      @cfg.death_handlers.delete(@death_handler)
      Thread.current[:sidekiq_redis_pool] = nil
      Sidekiq::Disclosure.policy = @previous_policy
      Sidekiq.default_configuration[:disclosure] = @previous_global_disclosure
    end
  end
end

DLP_MARKER = "INTERNAL-DIAG-MARKER-58362-7F3A9C2E"
DLP_TOKEN = "tok_live_9f3a2c7e1b4d8a0f"
DLP_API_KEY = "sk-live-9f3a2c7e1b4d8a0f"

class DlpAcceptanceLeakError < StandardError; end

class DlpAcceptanceSensitiveWorker
  include Sidekiq::Job

  sidekiq_options queue: "feedback", retry: 2

  def perform(_order_id, _credential)
    message = "payment authorization failed for order ORD-58362: gateway token=#{DLP_TOKEN} rejected by internal router"
    exception = DlpAcceptanceLeakError.new(message)
    exception.set_backtrace([
      "/srv/internal/payment_gateway.rb:137:in `authorize'",
      "/srv/internal/secret_router.rb:88:in `route' <#{DLP_MARKER}>",
      "#{__FILE__}:#{__LINE__}:in `perform'"
    ])
    raise exception
  end
end

class DlpAcceptancePlainWorker
  include Sidekiq::Job

  sidekiq_options queue: "feedback", retry: 1

  def perform(order_id)
    raise RuntimeError, "plain worker failure: disk full on volume /data for order #{order_id}"
  end
end

class DlpDisclosureAcceptanceTest < Minitest::Test
  SENSITIVE_JID = "dlp58362sensitivejid0001"
  PLAIN_JID = "dlp58362plainjid00000002"

  SENSITIVE_ARGS = [
    "ORD-58362",
    {"api_key" => DLP_API_KEY, "tenant" => "feedback-58362", "amount" => 42}
  ].freeze

  def setup
    @harness = DlpAcceptance::Harness.new
  end

  def teardown
    @harness.teardown
  end

  def test_sensitive_failure_walks_from_first_failure_to_dead_set
    payload = sensitive_payload

    first_error = @harness.process_once(payload)
    assert_kind_of DlpAcceptanceLeakError, first_error
    assert_includes first_error.message, DLP_TOKEN

    # --- Stage 1: first failure is scheduled for its first retry ----------
    retry_set = @harness.retry_set
    assert_equal 1, retry_set.size
    retry_entry = retry_set.find_job(SENSITIVE_JID)
    refute_nil retry_entry
    assert_equal Sidekiq::Disclosure::STAGE_RETRY, retry_entry.failure_stage
    assert_equal 0, retry_entry["retry_count"]
    assert_equal "DlpAcceptanceSensitiveWorker", retry_entry.klass
    assert_equal "feedback", retry_entry.queue
    # The retry mechanism must still read the complete original parameters.
    assert_equal SENSITIVE_ARGS, retry_entry.args
    assert_redacted_record(retry_entry)

    # The retry poller hands the due serialized entry back to a processor.
    next_payload = retry_entry.value
    retry_entry.delete

    # --- Stage 2: first retry fails again -------------------------------
    second_error = @harness.process_once(next_payload)
    assert_kind_of DlpAcceptanceLeakError, second_error

    retry_set = @harness.retry_set
    assert_equal 1, retry_set.size
    retry_entry = retry_set.find_job(SENSITIVE_JID)
    refute_nil retry_entry
    assert_equal 1, retry_entry["retry_count"]
    assert_equal SENSITIVE_ARGS, retry_entry.args
    assert_redacted_record(retry_entry)

    next_payload = retry_entry.value
    retry_entry.delete

    # --- Stage 3: retry budget exhausted -> dead set --------------------
    third_error = @harness.process_once(next_payload)
    assert_kind_of DlpAcceptanceLeakError, third_error

    assert_equal 0, @harness.retry_set.size
    dead_set = @harness.dead_set
    assert_equal 1, dead_set.size
    dead_entry = dead_set.find_job(SENSITIVE_JID)
    refute_nil dead_entry
    assert_equal Sidekiq::Disclosure::STAGE_DEAD, dead_entry.failure_stage
    assert_equal 2, dead_entry["retry_count"]
    assert_equal SENSITIVE_ARGS, dead_entry.args
    assert_redacted_record(dead_entry)

    # --- Public summaries: same jid, every failure stage linked ---------
    summaries = @harness.public_ledger.records
    assert_equal 3, summaries.size
    assert_equal [SENSITIVE_JID] * 3, summaries.map(&:jid)
    assert_equal %w[retry retry dead], summaries.map(&:stage)
    assert_equal [0, 1, 2], summaries.map(&:retry_count)
    assert_equal [1, 2, 3], summaries.map(&:attempt)
    summaries.each { |summary| assert_redacted_summary(summary) }

    dead_summary = summaries.last
    assert_equal "dead", dead_summary.stage
    assert_equal "#{SENSITIVE_JID}:dead:2", dead_summary.correlation_key
    # The public summary is allowlisted and never carries job arguments.
    refute_includes dead_summary.to_h.keys, :args

    # The dead payload itself embeds the shareable forensic record.
    embedded = dead_entry["public_summary"]
    assert_kind_of Hash, embedded
    assert_equal SENSITIVE_JID, embedded["jid"]
    assert_equal "dead", embedded["stage"]
    assert_equal 2, embedded["retry_count"]
    assert_no_secret(Sidekiq.dump_json(embedded))

    # --- Internal diagnostics keep the marker for approved observers -----
    diagnostics = @harness.internal_ledger.records
    assert_equal 3, diagnostics.size
    diagnostics.each do |diagnostic|
      assert_includes diagnostic.message, DLP_TOKEN
      assert_includes diagnostic.backtrace.join("\n"), DLP_MARKER
      assert_equal SENSITIVE_ARGS, diagnostic.job["args"]
    end

    death_observations = @harness.death_observations
    assert_equal 1, death_observations.size
    assert_includes death_observations.first[:exception].message, DLP_TOKEN
    assert_equal SENSITIVE_ARGS, death_observations.first[:job]["args"]

    # --- Processor reports (default logger) use the same decision --------
    log_text = @harness.log_text
    assert_includes log_text, "context=Job raised exception"
    assert_includes log_text, "disclosure_dlp_acceptance_test.rb"
    assert_includes log_text, Sidekiq::Disclosure::REDACTION
    assert_no_secret(log_text)

    # --- The retry mechanism can still consume the complete dead params --
    raw_dead_payload = Sidekiq.load_json(dead_entry.value)
    assert_equal SENSITIVE_ARGS, raw_dead_payload["args"]

    # Real SortedEntry#retry path: moves the dead record back onto the
    # queue through Sidekiq::Client with the in-memory store.
    dead_entry.retry
    queued_payloads = @harness.store.lrange("queue:feedback", 0, -1)
    assert_equal 1, queued_payloads.size
    requeued = Sidekiq.load_json(queued_payloads.first)
    assert_equal SENSITIVE_JID, requeued["jid"]
    assert_equal SENSITIVE_ARGS, requeued["args"]
    assert_empty @harness.dead_set.to_a

    # Every processed attempt acknowledged its unit of work.
    assert_equal 3, @harness.uows.size
    assert_equal [1, 1, 1], @harness.uows.map(&:ack_count)
  end

  def test_plain_exception_without_sensitive_fields_passes_through_unchanged
    payload = {
      "class" => "DlpAcceptancePlainWorker",
      "args" => ["ORD-PLAIN-7"],
      "queue" => "feedback",
      "jid" => PLAIN_JID,
      "retry" => 1,
      "backtrace" => true
    }
    payload_json = Sidekiq.dump_json(payload)

    first_error = @harness.process_once(payload_json)
    assert_kind_of RuntimeError, first_error

    retry_entry = @harness.retry_set.find_job(PLAIN_JID)
    refute_nil retry_entry
    assert_equal ["ORD-PLAIN-7"], retry_entry.args
    assert_equal "plain worker failure: disk full on volume /data for order ORD-PLAIN-7",
      retry_entry.error_message
    assert_includes retry_entry.error_backtrace.join("\n"),
      "disclosure_dlp_acceptance_test.rb"
    refute_includes retry_entry.error_message, Sidekiq::Disclosure::REDACTION
    retry_entry.delete

    second_error = @harness.process_once(retry_entry.value)
    assert_kind_of RuntimeError, second_error

    dead_entry = @harness.dead_set.find_job(PLAIN_JID)
    refute_nil dead_entry
    assert_equal "dead", dead_entry.failure_stage
    assert_equal "plain worker failure: disk full on volume /data for order ORD-PLAIN-7",
      dead_entry.error_message
    assert_includes dead_entry.error_backtrace.join("\n"),
      "disclosure_dlp_acceptance_test.rb"

    summaries = @harness.public_ledger.records
    assert_equal 2, summaries.size
    assert_equal %w[retry dead], summaries.map(&:stage)
    summaries.each do |summary|
      assert_equal "plain worker failure: disk full on volume /data for order ORD-PLAIN-7",
        summary.error_message
      refute_includes summary.error_message, Sidekiq::Disclosure::REDACTION
      refute_includes summary.error_backtrace.join("\n"), Sidekiq::Disclosure::REDACTION
    end

    # No redaction marker anywhere in the plain processor report.
    refute_includes @harness.log_text, Sidekiq::Disclosure::REDACTION

    diagnostic = @harness.internal_ledger.records.last
    assert_includes diagnostic.message, "disk full on volume /data"
  end

  def test_failing_error_handler_report_also_uses_restricted_output
    bad_handler = lambda do |_exception, _context, _config|
      raise DlpAcceptanceLeakError,
        "handler report crashed with #{DLP_MARKER} token=handler-tok-#{DLP_TOKEN}"
    end
    @harness.cfg.error_handlers << bad_handler
    begin
      @harness.cfg.handle_exception(
        DlpAcceptanceLeakError.new("outer processor failure #{DLP_MARKER}"),
        {context: "Job raised exception"}
      )

      log_text = @harness.log_text
      assert_includes log_text, "!!! ERROR HANDLER THREW AN ERROR !!!"
      assert_includes log_text, Sidekiq::Disclosure::REDACTION
      assert_no_secret(log_text)
    ensure
      @harness.cfg.error_handlers.delete(bad_handler)
    end
  end

  private

  def sensitive_payload
    Sidekiq.dump_json(
      "class" => "DlpAcceptanceSensitiveWorker",
      "args" => SENSITIVE_ARGS.dup,
      "queue" => "feedback",
      "jid" => SENSITIVE_JID,
      "retry" => 2,
      "backtrace" => true
    )
  end

  def assert_redacted_record(entry)
    message = entry["error_message"]
    refute_includes message, DLP_TOKEN
    refute_includes message, DLP_MARKER
    assert_includes message, Sidekiq::Disclosure::REDACTION
    # The accessor applies the same decision to already-disclosed storage.
    assert_equal message, entry.error_message

    backtrace = entry.error_backtrace
    assert_kind_of Array, backtrace
    joined = backtrace.join("\n")
    refute_includes joined, DLP_MARKER
    assert_includes joined, Sidekiq::Disclosure::REDACTION
    # Non-sensitive frames remain usable for diagnosis.
    assert_includes joined, "secret_router.rb"
  end

  def assert_redacted_summary(summary)
    refute_includes summary.error_message, DLP_TOKEN
    refute_includes summary.error_message, DLP_MARKER
    assert_includes summary.error_message, Sidekiq::Disclosure::REDACTION
    refute_includes summary.error_backtrace.join("\n"), DLP_MARKER
    assert_includes summary.error_backtrace.join("\n"), Sidekiq::Disclosure::REDACTION
  end

  def assert_no_secret(text)
    [DLP_MARKER, DLP_TOKEN, DLP_API_KEY, "tok_live_", "sk-live-", "handler-tok-"].each do |fragment|
      refute_includes text, fragment, "restricted fragment reached public output: #{fragment}"
    end
  end
end

class DlpDisclosurePolicyUnitTest < Minitest::Test
  def test_default_policy_redacts_labeled_and_marker_data_but_keeps_plain_text
    policy = Sidekiq::Disclosure::Policy.new

    plain = "kerblammo! something didn't work on /data/volume"
    assert_equal plain, policy.redact(plain)
    assert_equal "gateway [REDACTED] rejected",
      policy.redact("gateway token=secret-value-123 rejected")
    redacted = policy.redact("marker #{DLP_MARKER} present")
    refute_includes redacted, DLP_MARKER
    assert_includes redacted, Sidekiq::Disclosure::REDACTION
  end

  def test_policy_supports_custom_patterns_disabling_and_idempotency
    policy = Sidekiq::Disclosure::Policy.new(patterns: [/CUSTOM-MARKER-[A-Z0-9]+/])
    once = policy.redact("see CUSTOM-MARKER-ABCD1234 here")
    assert_equal "see [REDACTED] here", once
    assert_equal once, policy.redact(once)

    disabled = Sidekiq::Disclosure::Policy.new(enabled: false, patterns: [/SECRET/])
    assert_equal "SECRET stays", disabled.redact("SECRET stays")
  end

  def test_redact_value_withholds_sensitive_hash_keys_but_preserves_shape
    policy = Sidekiq::Disclosure::Policy.new
    context = {
      "context" => "job failed",
      "job" => {"class" => "W", "args" => [{"api_key" => DLP_API_KEY, "ok" => 1}]}
    }
    redacted = policy.redact_value(context)

    assert_equal "job failed", redacted["context"]
    assert_equal "W", redacted["job"]["class"]
    assert_equal Sidekiq::Disclosure::REDACTION, redacted["job"]["args"].first["api_key"]
    assert_equal 1, redacted["job"]["args"].first["ok"]
  end

  def test_ledger_collects_records_by_jid
    ledger = Sidekiq::Disclosure::Ledger.new
    summary = Sidekiq::Disclosure::Summary.build(
      {"jid" => "jid-1", "class" => "W", "error_message" => "boom"},
      stage: "dead"
    )
    ledger << summary

    assert_equal 1, ledger.size
    assert_equal [summary], ledger.for_jid("jid-1")
    assert_empty ledger.for_jid("other")
    ledger.clear!
    assert_empty ledger.records
  end
end
