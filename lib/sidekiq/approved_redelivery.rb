# frozen_string_literal: true

require "digest"
require "json"
require "securerandom"
require "time"

module Sidekiq
  # Approval-bound manual redelivery of archived job records.
  #
  # The on-call Web UI already knows how to move a `retry`, `dead` or
  # `schedule` entry back onto a queue, but the existing locator is only
  # `score-jid`. A JID is the job identity of one logical execution chain;
  # the same JID can have more than one archived record (a newer retry
  # stage, a record moved between collections, a replaced payload). An
  # approval that only names the JID cannot tell those records apart and
  # cannot prove which archive revision was actually consumed.
  #
  # This module makes a one-time approval bind to the *selected* archived
  # record through three coordinates:
  #
  #   * `record_version`    - content fingerprint of the exact archived member;
  #   * `source_collection` - the sorted set the record lives in
  #                          (`retry`, `dead` or `schedule`);
  #   * `job_identity`     - the Sidekiq JID carried by the payload.
  #
  # Execution is an idempotent operation keyed by the approval. The approval
  # is claimed exactly once; if the queue submission result is unknown
  # (process interruption, lost acknowledgement), the same operation can be
  # viewed and reconciled against the real queue. Recovery never submits a
  # second message and never consumes the approval a second time.
  #
  # The core is persistence and transport agnostic: tests and local
  # demonstrations inject in-memory doubles; the Sidekiq adapter in
  # `sidekiq_adapter.rb` resolves real `Sidekiq::SortedEntry` records and
  # performs the real removal + `Sidekiq::Client.push` path.
  module ApprovedRedelivery
    VERSION_PREFIX = "sha256"

    # Sorted-set names backed by Sidekiq's `RetrySet`, `DeadSet` and
    # `ScheduledSet`. These are the Redis keys of the archive collections.
    SOURCE_COLLECTIONS = %w[retry dead schedule].freeze

    # The redelivery action mirroring the Web UI buttons: manual retry
    # decrements `retry_count` (`SortedEntry#retry`); scheduled jobs are
    # added to the queue without touching retry counters
    # (`SortedEntry#add_to_queue`).
    ACTION_BY_SOURCE = {
      "retry" => :retry,
      "dead" => :retry,
      "schedule" => :add_to_queue
    }.freeze

    # Permission decision reason codes. `:approved` is the only allowed one.
    REASON_TEXT = {
      approved: "许可通过：三项绑定全部匹配",
      approval_not_found: "许可不存在：找不到该批准单",
      approval_revoked: "许可已撤销",
      approval_consumed: "许可已消费：一次批准只能重投一次",
      approval_expired: "许可已过期",
      binding_invalid: "许可绑定不完整",
      job_identity_mismatch: "作业身份不匹配：请求的 JID 不是批准绑定的 JID",
      source_mismatch: "来源集合不匹配：记录不在批准绑定的存档集合",
      record_version_mismatch: "记录版本不匹配：同 JID 的另一条存档不能使用本批准",
      record_not_found: "存档记录不存在：选中的记录已被删除或移出",
      operation_not_found: "没有可恢复的重投操作",
      approval_already_consumed: "批准已被另一次操作消费"
    }.freeze

    class Error < StandardError; end

    # Raised by a queue transport when the submission outcome cannot be
    # confirmed. The write may already have reached the queue; `partial_receipt`
    # carries whatever evidence the transport observed before the loss.
    class SubmissionStatusUnknown < Error
      attr_reader :partial_receipt

      def initialize(message = "queue submission status unconfirmed", partial_receipt: nil)
        super(message)
        @partial_receipt = partial_receipt
      end
    end

    # Raised by a queue transport when the submission definitively failed
    # before (or without) a queue write.
    class SubmissionFailed < Error; end

    module_function

    # Monotonic millisecond clock seam so scenarios can be deterministic.
    def clock
      @clock ||= -> { Time.now }
    end

    def clock=(callable)
      @clock = callable
    end

    def reset_clock!
      @clock = nil
    end

    def now_ms
      (clock.call.to_f * 1000).to_i
    end

    # Content version of an exact archived member (the raw Redis sorted-set
    # value). Identical bytes => identical version; any payload revision
    # (new retry stage, edited arguments, moved record) changes the version.
    def record_version(member)
      return nil if member.nil?
      material = member.is_a?(String) ? member : JSON.generate(member)
      "#{VERSION_PREFIX}:#{Digest::SHA256.hexdigest(material)}"
    end

    # Digest of a structured object after canonicalizing object key order,
    # used for queue message evidence and reconciliation.
    def canonical_digest(object)
      "#{VERSION_PREFIX}:#{Digest::SHA256.hexdigest(canonical_json(object))}"
    end

    def canonical_json(object)
      JSON.generate(canonicalize(object))
    end

    def canonicalize(value)
      case value
      when Hash
        value.keys.sort_by(&:to_s).each_with_object({}) do |key, result|
          result[key.to_s] = canonicalize(value[key])
        end
      when Array
        value.map { |item| canonicalize(item) }
      else
        value
      end
    end

    # Parse the Web UI row key `"<score>-<jid>"` used by
    # `Sidekiq::Web::Helpers#parse_key`. The JID may itself contain dashes;
    # only the first separator is split.
    def parse_key(key)
      return [nil, nil] if key.nil? || key.to_s.empty?

      score, jid = key.to_s.split("-", 2)
      [score ? score.to_f : nil, jid]
    end

    def action_for(source)
      ACTION_BY_SOURCE.fetch(source.to_s) do
        raise ArgumentError, "unknown source collection: #{source.inspect}"
      end
    end

    # The three-coordinate permission binding. Value equality is structural
    # so an approval and the live record coordinates can be compared directly.
    class Binding
      attr_reader :record_version, :source_collection, :job_identity

      def initialize(record_version:, source_collection:, job_identity:)
        @record_version = record_version.to_s
        @source_collection = source_collection.to_s
        @job_identity = job_identity.to_s
      end

      def valid?
        !@record_version.empty? &&
          SOURCE_COLLECTIONS.include?(@source_collection) &&
          !@job_identity.empty?
      end

      def ==(other)
        other.is_a?(Binding) &&
          @record_version == other.record_version &&
          @source_collection == other.source_collection &&
          @job_identity == other.job_identity
      end
      alias_method :eql?, :==

      def hash
        [@record_version, @source_collection, @job_identity].hash
      end

      def to_h
        {
          "record_version" => @record_version,
          "source_collection" => @source_collection,
          "job_identity" => @job_identity
        }
      end

      def self.from_h(data)
        data = {} if data.nil?
        new(
          record_version: data["record_version"] || data[:record_version],
          source_collection: data["source_collection"] || data[:source_collection],
          job_identity: data["job_identity"] || data[:job_identity]
        )
      end

      def self.for_record(source_collection, record_version, job_identity)
        new(
          record_version: record_version,
          source_collection: source_collection,
          job_identity: job_identity
        )
      end

      # Stable short correlation token for logs and evidence labels.
      def correlation_id
        Digest::SHA256.hexdigest([@source_collection, @job_identity, @record_version].join("\x1f"))[0, 16]
      end
    end

    # A single-use approval issued by the approval workflow (or a local
    # issuer double). The binding is fixed at issue time and never widens.
    class Approval
      STATUSES = %w[active consumed revoked].freeze

      attr_reader :approval_id, :binding, :approver, :reason,
        :issued_at_ms, :expires_at_ms, :scope
      attr_accessor :status, :operation_id, :consumed_at_ms, :denials

      def initialize(approval_id:, binding:, approver:, reason: "",
        issued_at_ms: nil, expires_at_ms: nil, status: :active,
        operation_id: nil, consumed_at_ms: nil, denials: [], scope: "redeliver")
        @approval_id = approval_id
        @binding = binding
        @approver = approver
        @reason = reason
        @issued_at_ms = issued_at_ms || ApprovedRedelivery.now_ms
        @expires_at_ms = expires_at_ms
        @status = status.to_sym
        @operation_id = operation_id
        @consumed_at_ms = consumed_at_ms
        @denials = denials
        @scope = scope
      end

      def self.issue(binding:, approver: "on-call-operator", reason: "",
        ttl_seconds: nil, id: nil, now_ms: nil)
        issued = now_ms || ApprovedRedelivery.now_ms
        new(
          approval_id: id || "apr_#{SecureRandom.hex(12)}",
          binding: binding,
          approver: approver,
          reason: reason,
          issued_at_ms: issued,
          expires_at_ms: ttl_seconds ? issued + (ttl_seconds * 1000).to_i : nil
        )
      end

      def active?(now_ms = ApprovedRedelivery.now_ms)
        @status == :active && (@expires_at_ms.nil? || now_ms < @expires_at_ms)
      end

      def consumed?
        @status == :consumed
      end

      def revoked?
        @status == :revoked
      end

      def expired?(now_ms = ApprovedRedelivery.now_ms)
        !@expires_at_ms.nil? && now_ms >= @expires_at_ms
      end

      def to_h
        {
          "approval_id" => @approval_id,
          "binding" => @binding.to_h,
          "approver" => @approver,
          "reason" => @reason,
          "scope" => @scope,
          "status" => @status.to_s,
          "issued_at_ms" => @issued_at_ms,
          "expires_at_ms" => @expires_at_ms,
          "operation_id" => @operation_id,
          "consumed_at_ms" => @consumed_at_ms,
          "denials" => @denials
        }
      end

      def self.from_h(data)
        return nil if data.nil?

        binding_data = data["binding"] || data[:binding]
        new(
          approval_id: data["approval_id"] || data[:approval_id],
          binding: Binding.from_h(binding_data),
          approver: data["approver"] || data[:approver],
          reason: data["reason"] || data[:reason].to_s,
          scope: data["scope"] || data[:scope] || "redeliver",
          issued_at_ms: data["issued_at_ms"] || data[:issued_at_ms],
          expires_at_ms: data["expires_at_ms"] || data[:expires_at_ms],
          status: data["status"] || data[:status] || "active",
          operation_id: data["operation_id"] || data[:operation_id],
          consumed_at_ms: data["consumed_at_ms"] || data[:consumed_at_ms],
          denials: data["denials"] || data[:denials] || []
        )
      end
    end

    # The result of a permission check. Carries the expected binding, the
    # live coordinates observed in the archive and per-dimension check rows
    # so the UI/report can show exactly why permission was granted or denied.
    class Decision
      attr_reader :allowed, :reason, :approval_id, :expected, :actual,
        :checks, :message, :candidates
      attr_accessor :record

      def initialize(allowed:, reason:, approval_id: nil, expected: nil,
        actual: nil, checks: [], message: nil, candidates: [])
        @allowed = allowed
        @reason = reason.to_sym
        @approval_id = approval_id
        @expected = expected
        @actual = actual
        @checks = checks
        @message = message || REASON_TEXT[@reason]
        @candidates = candidates
      end

      def allowed?
        @allowed
      end

      def denied?
        !@allowed
      end

      def to_h
        {
          "allowed" => @allowed,
          "permission" => @allowed ? "ALLOWED" : "DENIED",
          "reason" => @reason.to_s,
          "reason_text" => @message,
          "approval_id" => @approval_id,
          "expected_binding" => @expected&.to_h,
          "actual_binding" => @actual&.to_h,
          "candidate_bindings" => @candidates.map(&:to_h),
          "checks" => @checks
        }
      end

      def self.allowed(approval:, record:, checks:)
        new(
          allowed: true,
          reason: :approved,
          approval_id: approval.approval_id,
          expected: approval.binding,
          actual: record.binding,
          checks: checks
        ).tap { |decision| decision.record = record }
      end

      def self.denied(reason, approval_id: nil, expected: nil, actual: nil,
        checks: [], candidates: [])
        new(
          allowed: false,
          reason: reason,
          approval_id: approval_id,
          expected: expected,
          actual: actual,
          checks: checks,
          candidates: candidates
        )
      end

      def check(name, ok, expected: nil, actual: nil)
        @checks << {
          "name" => name,
          "ok" => !!ok,
          "expected" => expected,
          "actual" => actual
        }
      end
    end

    # Evidence returned by a queue submission attempt.
    class Receipt
      attr_reader :status, :transport, :queue, :jid, :message_digest,
        :queue_length_after, :submitted_at_ms, :evidence, :reconciled

      def initialize(status:, transport:, queue:, jid:, message_digest:,
        queue_length_after: nil, submitted_at_ms: nil, evidence: {}, reconciled: false)
        @status = status.to_sym
        @transport = transport
        @queue = queue
        @jid = jid
        @message_digest = message_digest
        @queue_length_after = queue_length_after
        @submitted_at_ms = submitted_at_ms || ApprovedRedelivery.now_ms
        @evidence = evidence
        @reconciled = reconciled
      end

      def confirmed?
        @status == :confirmed
      end

      def unknown?
        @status == :unknown
      end

      def as_unknown
        Receipt.new(
          status: :unknown, transport: @transport, queue: @queue, jid: @jid,
          message_digest: @message_digest, queue_length_after: @queue_length_after,
          submitted_at_ms: @submitted_at_ms, evidence: @evidence, reconciled: false
        )
      end

      def as_reconciled(extra_evidence)
        Receipt.new(
          status: :confirmed, transport: @transport, queue: @queue, jid: @jid,
          message_digest: @message_digest, queue_length_after: @queue_length_after,
          submitted_at_ms: @submitted_at_ms,
          evidence: @evidence.merge("reconciliation" => extra_evidence),
          reconciled: true
        )
      end

      def to_h
        {
          "status" => @status.to_s,
          "transport" => @transport,
          "queue" => @queue,
          "jid" => @jid,
          "message_digest" => @message_digest,
          "queue_length_after" => @queue_length_after,
          "submitted_at_ms" => @submitted_at_ms,
          "reconciled" => @reconciled,
          "evidence" => @evidence
        }
      end

      def self.from_h(data)
        return nil if data.nil?

        new(
          status: data["status"] || data[:status] || "confirmed",
          transport: data["transport"] || data[:transport],
          queue: data["queue"] || data[:queue],
          jid: data["jid"] || data[:jid],
          message_digest: data["message_digest"] || data[:message_digest],
          queue_length_after: data["queue_length_after"] || data[:queue_length_after],
          submitted_at_ms: data["submitted_at_ms"] || data[:submitted_at_ms],
          evidence: data["evidence"] || data[:evidence] || {},
          reconciled: data["reconciled"] || data[:reconciled] || false
        )
      end
    end

    # One consumption attempt for one approval. There is at most one operation
    # per approval; recovery resumes this same record instead of creating a
    # new consumption.
    class Operation
      STATES = %w[claimed submitting succeeded uncertain failed].freeze

      attr_reader :operation_id, :approval_id, :binding, :action,
        :created_at_ms, :events
      attr_accessor :state, :receipt, :error, :updated_at_ms, :reconciled_at_ms

      def initialize(approval_id:, binding:, action:, operation_id: nil,
        created_at_ms: nil)
        @operation_id = operation_id || "op_#{SecureRandom.hex(12)}"
        @approval_id = approval_id
        @binding = binding
        @action = action.to_sym
        @state = :claimed
        @created_at_ms = created_at_ms || ApprovedRedelivery.now_ms
        @updated_at_ms = @created_at_ms
        @events = []
        @receipt = nil
        @error = nil
        @reconciled_at_ms = nil
        event!(:operation_created, "approval_id" => approval_id, "action" => @action.to_s)
      end

      def event!(name, details = {})
        @events << {
          "at_ms" => ApprovedRedelivery.now_ms,
          "event" => name.to_s,
          "details" => stringify_keys(details)
        }
        @updated_at_ms = ApprovedRedelivery.now_ms
      end

      def mark_submitting!
        @state = :submitting
        event!(:submission_started)
      end

      def succeed!(receipt, reconciled: false)
        @state = :succeeded
        @receipt = receipt
        @reconciled_at_ms = ApprovedRedelivery.now_ms if reconciled
        event!(reconciled ? :submission_reconciled : :submission_confirmed, receipt.to_h)
      end

      def mark_uncertain!(error, partial_receipt: nil)
        @state = :uncertain
        # Keep the partial receipt (queue/JID coordinates) so recovery can
        # reconcile against the real queue without a second submission.
        @receipt = partial_receipt if partial_receipt
        @error = {"class" => error.class.name, "message" => error.message}
        event!(:submission_status_unknown,
          "error_class" => error.class.name,
          "error_message" => error.message,
          "partial_receipt" => partial_receipt&.to_h)
      end

      def fail!(error)
        @state = :failed
        @error = {"class" => error.class.name, "message" => error.message}
        event!(:submission_failed,
          "error_class" => error.class.name,
          "error_message" => error.message)
      end

      def terminal?
        %i[succeeded failed].include?(@state)
      end

      def succeeded?
        @state == :succeeded
      end

      def failed?
        @state == :failed
      end

      def uncertain?
        @state == :uncertain || @state == :claimed || @state == :submitting
      end

      def to_h
        {
          "operation_id" => @operation_id,
          "approval_id" => @approval_id,
          "binding" => @binding.to_h,
          "action" => @action.to_s,
          "state" => @state.to_s,
          "created_at_ms" => @created_at_ms,
          "updated_at_ms" => @updated_at_ms,
          "reconciled_at_ms" => @reconciled_at_ms,
          "receipt" => @receipt&.to_h,
          "error" => @error,
          "events" => @events
        }
      end

      def self.from_h(data)
        return nil if data.nil?

        operation = new(
          approval_id: data["approval_id"] || data[:approval_id],
          binding: Binding.from_h(data["binding"] || data[:binding]),
          action: data["action"] || data[:action] || "retry",
          operation_id: data["operation_id"] || data[:operation_id],
          created_at_ms: data["created_at_ms"] || data[:created_at_ms]
        )
        operation.instance_variable_set(:@state, (data["state"] || data[:state] || "claimed").to_sym)
        operation.instance_variable_set(:@updated_at_ms, data["updated_at_ms"] || data[:updated_at_ms])
        operation.instance_variable_set(:@reconciled_at_ms, data["reconciled_at_ms"] || data[:reconciled_at_ms])
        operation.instance_variable_set(:@receipt, Receipt.from_h(data["receipt"] || data[:receipt]))
        operation.instance_variable_set(:@error, data["error"] || data[:error])
        operation.instance_variable_set(:@events, data["events"] || data[:events] || [])
        operation
      end

      private

      def stringify_keys(value)
        case value
        when Hash
          value.each_with_object({}) { |(key, val), result| result[key.to_s] = stringify_keys(val) }
        when Array
          value.map { |item| stringify_keys(item) }
        else
          value
        end
      end
    end

    # DTO for the archived record resolved by an `Archive` adapter. The
    # optional `native` carries the repository object (e.g. a
    # `Sidekiq::SortedEntry`) for the real transport.
    class ArchivedRecord
      attr_reader :source, :score, :raw_member, :payload, :native

      def initialize(source:, score:, raw_member:, native: nil)
        @source = source.to_s
        @score = score.is_a?(Numeric) ? score.to_f : score
        @raw_member = raw_member
        @native = native
        @payload = begin
          JSON.parse(raw_member)
        rescue JSON::ParserError
          {}
        end
      end

      def jid
        @payload["jid"]
      end

      def queue
        @payload["queue"]
      end

      def klass
        @payload["class"]
      end

      def record_version
        ApprovedRedelivery.record_version(@raw_member)
      end

      def binding
        Binding.new(
          record_version: record_version,
          source_collection: @source,
          job_identity: jid
        )
      end

      def action
        ApprovedRedelivery.action_for(@source)
      end

      # The message that a redelivery would enqueue, applying the same
      # retry-counter adjustment as `Sidekiq::SortedEntry#retry`.
      def outbound_message
        message = @payload.dup
        if action == :retry && message.key?("retry_count") && message["retry_count"]
          message["retry_count"] -= 1
        end
        message
      end

      def outbound_json
        JSON.generate(outbound_message)
      end

      def message_digest
        ApprovedRedelivery.canonical_digest(outbound_message)
      end

      def to_h
        {
          "source_collection" => @source,
          "score" => @score,
          "jid" => jid,
          "queue" => queue,
          "job_class" => klass,
          "record_version" => record_version,
          "message_digest" => message_digest
        }
      end
    end

    # Outcome of a service call. `status` is one of `:succeeded`,
    # `:uncertain`, `:denied`, `:failed`.
    class Outcome
      attr_reader :status, :decision, :operation, :replayed, :recovered, :message

      def initialize(status:, decision: nil, operation: nil,
        replayed: false, recovered: false, message: nil)
        @status = status.to_sym
        @decision = decision
        @operation = operation
        @replayed = replayed
        @recovered = recovered
        @message = message
      end

      def succeeded?
        @status == :succeeded
      end

      def approval_id
        @decision&.approval_id || @operation&.approval_id
      end

      def denied?
        @status == :denied
      end

      def uncertain?
        @status == :uncertain
      end

      def failed?
        @status == :failed
      end

      def to_h
        {
          "status" => @status.to_s,
          "permission" => @decision ? @decision.to_h["permission"] : nil,
          "reason" => @decision&.reason.to_s,
          "reason_text" => @message || @decision&.message,
          "approval_id" => @decision&.approval_id || @operation&.approval_id,
          "operation_id" => @operation&.operation_id,
          "operation_state" => @operation&.state.to_s,
          "action" => @operation&.action.to_s,
          "replayed" => @replayed,
          "recovered" => @recovered,
          "decision" => @decision&.to_h,
          "operation" => @operation&.to_h
        }
      end

      def self.denied(decision)
        new(status: :denied, decision: decision, message: decision.message)
      end
    end

    # Thread-safe in-process ledger for tests, local demonstrations and
    # single-process deployments. The `Ledger` port is small enough that a
    # Redis/DB adapter can replace it (see `RedisLedger`).
    class MemoryLedger
      def initialize
        @mutex = Mutex.new
        @approvals = {}
        @operations = {}
        @operations_by_approval = {}
      end

      def save_approval(approval)
        @mutex.synchronize { @approvals[approval.approval_id] = approval }
        approval
      end

      def find_approval(approval_id)
        @mutex.synchronize { @approvals[approval_id] }
      end

      # Atomic single-use claim. Returns true only when this call transitioned
      # the approval from `active` to `consumed`.
      def claim(approval_id, operation_id)
        @mutex.synchronize do
          approval = @approvals[approval_id]
          return false unless approval && approval.status == :active

          approval.status = :consumed
          approval.operation_id = operation_id
          approval.consumed_at_ms = ApprovedRedelivery.now_ms
          true
        end
      end

      def save_operation(operation)
        @mutex.synchronize do
          @operations[operation.operation_id] = operation
          @operations_by_approval[operation.approval_id] = operation.operation_id
        end
        operation
      end

      def find_operation(operation_id)
        @mutex.synchronize { @operations[operation_id] }
      end

      def find_operation_for_approval(approval_id)
        @mutex.synchronize do
          operation_id = @operations_by_approval[approval_id]
          operation_id ? @operations[operation_id] : nil
        end
      end

      def stats
        @mutex.synchronize do
          {
            approvals: @approvals.size,
            active_approvals: @approvals.values.count { |a| a.status == :active },
            consumed_approvals: @approvals.values.count { |a| a.consumed? },
            operations: @operations.size,
            succeeded_operations: @operations.values.count(&:succeeded?),
            uncertain_operations: @operations.values.count(&:uncertain?)
          }
        end
      end
    end

    # Orchestrates authorization, one-time claim, submission and recovery.
    #
    # Collaborators are injected duck-typed ports:
    #   archive    - `#fetch(source:, score:, jid:)` and optionally
    #                `#find_by_jid(jid)` returning `ArchivedRecord` lists;
    #   transport  - `#submit(record, operation)` returning a `Receipt` or
    #                raising `SubmissionStatusUnknown`/`SubmissionFailed`;
    #   inspector  - `#confirm?(operation)` used to reconcile an uncertain
    #                submission against the real queue.
    class Service
      attr_reader :ledger, :archive, :transport, :inspector

      def initialize(ledger: MemoryLedger.new, archive: nil, transport: nil, inspector: nil)
        @ledger = ledger
        @archive = archive
        @transport = transport
        @inspector = inspector
      end

      # Issue and persist a new approval bound to an exact record binding.
      def issue_approval(binding:, approver: "on-call-operator", reason: "",
        ttl_seconds: nil, id: nil)
        approval = Approval.issue(
          binding: binding,
          approver: approver,
          reason: reason,
          ttl_seconds: ttl_seconds,
          id: id
        )
        @ledger.save_approval(approval)
        approval
      end

      # Evaluate permission without performing any action or consuming the
      # approval. Safe to call repeatedly while reviewing a case.
      def authorize(approval_id:, source: nil, key: nil, score: nil, jid: nil)
        approval = @ledger.find_approval(approval_id)
        return Decision.denied(:approval_not_found, approval_id: approval_id) unless approval

        usability = check_approval_usable(approval)
        return usability if usability

        locate_and_decide(approval, source: source, key: key, score: score, jid: jid)
      end

      # Execute the approved redelivery. Idempotent per approval: a second
      # call returns the same operation outcome and never submits again.
      def execute(approval_id:, source: nil, key: nil, score: nil, jid: nil)
        approval = @ledger.find_approval(approval_id)
        return Outcome.denied(Decision.denied(:approval_not_found, approval_id: approval_id)) unless approval

        if (existing = @ledger.find_operation_for_approval(approval_id))
          return resume(existing, approval, replayed: true)
        end

        decision = locate_and_decide(approval, source: source, key: key, score: score, jid: jid)
        unless decision.allowed?
          record_denial(approval, decision)
          return Outcome.denied(decision)
        end

        record = decision.record
        operation = Operation.new(
          approval_id: approval.approval_id,
          binding: approval.binding,
          action: record.action
        )

        claimed = @ledger.claim(approval.approval_id, operation.operation_id)
        unless claimed
          existing = @ledger.find_operation_for_approval(approval_id)
          return resume(existing, approval, replayed: true) if existing

          return Outcome.denied(
            Decision.denied(:approval_already_consumed, approval_id: approval.approval_id,
              expected: approval.binding)
          )
        end

        # Re-read so ledger adapters that deserialize aggregates (Redis) hand
        # back the post-claim state instead of the stale pre-claim object.
        approval = @ledger.find_approval(approval_id) || approval
        @ledger.save_operation(operation)

        run_submission(operation, record, decision)
      end

      # View the approval plus its single consumption operation and evidence.
      def view(approval_id:)
        approval = @ledger.find_approval(approval_id)
        return nil unless approval

        operation = @ledger.find_operation_for_approval(approval_id)
        {
          "approval" => approval.to_h,
          "operation" => operation&.to_h,
          "ledger_stats" => @ledger.respond_to?(:stats) ? @ledger.stats : nil
        }
      end

      # Resume/reconcile the one operation bound to an approval after an
      # interruption. Returns the same operation result; never re-submits
      # when the queue already contains the message.
      def recover(approval_id:)
        approval = @ledger.find_approval(approval_id)
        operation = @ledger.find_operation_for_approval(approval_id) if approval

        unless operation
          decision = Decision.denied(:operation_not_found, approval_id: approval_id)
          return Outcome.denied(decision)
        end

        resume(operation, approval, recovered: true)
      end

      private

      def check_approval_usable(approval)
        if approval.revoked?
          Decision.denied(:approval_revoked, approval_id: approval.approval_id, expected: approval.binding)
        elsif approval.consumed?
          Decision.denied(:approval_consumed, approval_id: approval.approval_id, expected: approval.binding)
        elsif approval.expired?
          Decision.denied(:approval_expired, approval_id: approval.approval_id, expected: approval.binding)
        elsif !approval.binding.valid?
          Decision.denied(:binding_invalid, approval_id: approval.approval_id, expected: approval.binding)
        else
          nil
        end
      end

      def locate_and_decide(approval, source:, key:, score:, jid:)
        expected = approval.binding
        key_score, key_jid = ApprovedRedelivery.parse_key(key)

        requested_jid = jid || key_jid
        requested_score = score || key_score
        source_name = source || expected.source_collection

        records = @archive.fetch(
          source: source_name,
          score: requested_score,
          jid: expected.job_identity
        ) || []

        if requested_jid && requested_jid.to_s != expected.job_identity
          actual = Binding.new(
            record_version: expected.record_version,
            source_collection: source_name,
            job_identity: requested_jid
          )
          checks = [
            {"name" => "approval_active", "ok" => approval.active?,
             "expected" => "active", "actual" => approval.status.to_s},
            {"name" => "job_identity", "ok" => false,
             "expected" => expected.job_identity, "actual" => requested_jid}
          ]
          return Decision.denied(:job_identity_mismatch,
            approval_id: approval.approval_id, expected: expected, actual: actual, checks: checks)
        end

        matching = records.find do |record|
          record.source == expected.source_collection &&
            record.jid == expected.job_identity &&
            record.record_version == expected.record_version
        end

        checks = build_binding_checks(approval, expected, matching || records.first, records)
        if matching
          decision = Decision.allowed(approval: approval, record: matching, checks: checks)
          return decision
        end

        if records.any?
          actual = records.first.binding
          reason = mismatch_reason(expected, actual)
          return Decision.denied(reason, approval_id: approval.approval_id,
            expected: expected, actual: actual, checks: checks,
            candidates: records.map(&:binding))
        end

        elsewhere = @archive.respond_to?(:find_by_jid) ? (@archive.find_by_jid(expected.job_identity) || []) : []
        if elsewhere.any?
          actual = elsewhere.first.binding
          checks << {
            "name" => "record_present_in_other_collection",
            "ok" => false,
            "expected" => expected.source_collection,
            "actual" => actual.source_collection
          }
          reason = mismatch_reason(expected, actual)
          return Decision.denied(reason, approval_id: approval.approval_id,
            expected: expected, actual: actual, checks: checks,
            candidates: elsewhere.map(&:binding))
        end

        checks << {"name" => "record_present", "ok" => false,
                   "expected" => "record in #{expected.source_collection}", "actual" => nil}
        Decision.denied(:record_not_found, approval_id: approval.approval_id,
          expected: expected, checks: checks)
      end

      def build_binding_checks(approval, expected, observed, _records)
        checks = []
        checks << {
          "name" => "approval_active",
          "ok" => approval.active?,
          "expected" => "active",
          "actual" => approval.status.to_s
        }
        if observed
          checks << {"name" => "job_identity",
                     "ok" => observed.jid == expected.job_identity,
                     "expected" => expected.job_identity, "actual" => observed.jid}
          checks << {"name" => "source_collection",
                     "ok" => observed.source == expected.source_collection,
                     "expected" => expected.source_collection, "actual" => observed.source}
          checks << {"name" => "record_version",
                     "ok" => observed.record_version == expected.record_version,
                     "expected" => expected.record_version, "actual" => observed.record_version}
        else
          checks << {"name" => "job_identity", "ok" => false,
                     "expected" => expected.job_identity, "actual" => nil}
          checks << {"name" => "source_collection", "ok" => false,
                     "expected" => expected.source_collection, "actual" => nil}
          checks << {"name" => "record_version", "ok" => false,
                     "expected" => expected.record_version, "actual" => nil}
        end
        checks
      end

      def mismatch_reason(expected, actual)
        if actual.job_identity != expected.job_identity
          :job_identity_mismatch
        elsif actual.source_collection != expected.source_collection
          :source_mismatch
        else
          :record_version_mismatch
        end
      end

      def record_denial(approval, decision)
        approval.denials << decision.to_h
        @ledger.save_approval(approval)
      end

      def run_submission(operation, record, authorization)
        operation.mark_submitting!
        @ledger.save_operation(operation)

        begin
          receipt = @transport.submit(record, operation)
          operation.succeed!(receipt)
        rescue SubmissionStatusUnknown => ex
          operation.mark_uncertain!(ex, partial_receipt: ex.partial_receipt)
        rescue StandardError => ex
          operation.fail!(ex)
        end

        @ledger.save_operation(operation)
        outcome_for(operation, authorization)
      end

      def resume(operation, approval, replayed: false, recovered: false)
        return Outcome.denied(
          Decision.denied(:operation_not_found, approval_id: approval&.approval_id)
        ) unless operation

        if operation.succeeded?
          return Outcome.new(
            status: :succeeded,
            decision: replayed_decision(approval, operation),
            operation: operation,
            replayed: replayed,
            recovered: recovered || operation.receipt&.reconciled == true
          )
        end

        if operation.failed?
          return Outcome.new(
            status: :failed,
            decision: replayed_decision(approval, operation),
            operation: operation,
            replayed: replayed
          )
        end

        # Uncertain / interrupted: reconcile against the queue before doing
        # anything else. A confirmed match means the original write landed;
        # promote the SAME operation to succeeded with reconciliation evidence.
        if @inspector && @inspector.respond_to?(:confirm?) && @inspector.confirm?(operation)
          reconciled_receipt = (operation.receipt || placeholder_receipt(operation))
            .as_reconciled("queue scan matched the submitted job identity")
          operation.succeed!(reconciled_receipt, reconciled: true)
          @ledger.save_operation(operation)
          return Outcome.new(
            status: :succeeded,
            decision: replayed_decision(approval, operation),
            operation: operation,
            recovered: true
          )
        end

        Outcome.new(
          status: :uncertain,
          decision: replayed_decision(approval, operation),
          operation: operation,
          replayed: replayed,
          recovered: recovered,
          message: "queue submission status is still unconfirmed; inspect the queue or retry recovery"
        )
      end

      def placeholder_receipt(operation)
        Receipt.new(
          status: :unknown,
          transport: "unknown",
          queue: operation.binding.source_collection == "schedule" ? "default" : nil,
          jid: operation.binding.job_identity,
          message_digest: operation.binding.record_version
        )
      end

      def replayed_decision(approval, operation)
        Decision.new(
          allowed: true,
          reason: :approved,
          approval_id: operation.approval_id,
          expected: operation.binding,
          actual: operation.binding,
          checks: [{"name" => "one_time_consumption", "ok" => true,
                    "expected" => "single operation per approval",
                    "actual" => operation.operation_id}],
          message: REASON_TEXT[:approved]
        )
      end

      def outcome_for(operation, authorization = nil)
        status = case operation.state
                 when :succeeded then :succeeded
                 when :uncertain then :uncertain
                 when :failed then :failed
                 else :uncertain
                 end
        Outcome.new(
          status: status,
          decision: authorization || replayed_decision(@ledger.find_approval(operation.approval_id), operation),
          operation: operation
        )
      end
    end

    # Renders the per-case permission status, redelivery action and evidence
    # as plain text for terminals, test logs and the Web evidence page.
    module Reporter
      module_function

      def case_report(title:, outcome:, extra: nil, authorization: nil)
        lines = []
        rule = "=" * 78
        thin = "-" * 78
        lines << rule
        lines << "案例 CASE: #{title}"
        lines << "时间 AT: #{ApprovedRedelivery.now_ms} ms"
        lines << thin

        decision = authorization || outcome.decision
        if decision
          lines << "[许可状态 PERMISSION] #{decision.allowed ? "ALLOWED" : "DENIED"}  reason=#{decision.reason}"
          lines << "  说明: #{decision.message}"
          (decision.checks || []).each do |check|
            mark = check["ok"] ? "MATCH " : "MISMATCH"
            lines << "    - #{check["name"]}: #{mark}" \
                     " expected=#{inspect_value(check["expected"])}" \
                     " actual=#{inspect_value(check["actual"])}"
          end
          if decision.expected
            lines << "  批准绑定 BINDING(approved): #{format_binding(decision.expected)}"
          end
          if decision.actual
            lines << "  现场坐标 BINDING(live)    : #{format_binding(decision.actual)}"
          end
        else
          lines << "[许可状态 PERMISSION] (no decision)"
        end

        lines << thin
        lines << "[重投动作 ACTION]"
        operation = outcome.operation
        if operation
          lines << "  operation=#{operation.operation_id} state=#{operation.state} action=#{operation.action}"
          lines << "  approval=#{operation.approval_id} binding=#{format_binding(operation.binding)}"
          operation.events.each do |event|
            detail = event["details"].empty? ? "" : " #{inspect_value(event["details"])}"
            lines << "    #{event["at_ms"]} #{event["event"]}#{detail}"
          end
        elsif outcome.denied?
          lines << "  未执行重投：许可检查未通过，未调用队列提交，批准未被消费。"
        else
          lines << "  (no operation)"
        end

        lines << thin
        lines << "[证据 EVIDENCE]"
        receipt = operation&.receipt
        if receipt
          lines << "  receipt.status=#{receipt.status} transport=#{receipt.transport} reconciled=#{receipt.reconciled}"
          lines << "  queue=#{receipt.queue} jid=#{receipt.jid}"
          lines << "  message_digest=#{receipt.message_digest}"
          lines << "  queue_length_after=#{receipt.queue_length_after}"
          receipt.evidence.each do |key, value|
            lines << "  evidence.#{key}=#{inspect_value(value)}"
          end
        end
        if extra
          extra.each do |key, value|
            lines << "  #{key}: #{inspect_value(value)}"
          end
        end
        lines << rule
        lines.join("\n")
      end

      def view_report(view)
        return "(approval not found)" if view.nil?

        approval = Approval.from_h(view["approval"])
        operation = view["operation"] ? Operation.from_h(view["operation"]) : nil
        outcome = Outcome.new(
          status: operation ? (operation.succeeded? ? :succeeded : operation.uncertain? ? :uncertain : :failed) : :denied,
          decision: Decision.new(
            allowed: approval.active? || approval.consumed?,
            reason: approval.consumed? ? :approved : approval.status.to_sym,
            approval_id: approval.approval_id,
            expected: approval.binding
          ),
          operation: operation
        )
        stats = view["ledger_stats"]
        case_report(
          title: "批准单查看 / approval view #{approval.approval_id}",
          outcome: outcome,
          extra: {
            "approval.status" => approval.status.to_s,
            "approval.approver" => approval.approver,
            "approval.reason" => approval.reason,
            "approval.denials" => approval.denials.size,
            "ledger_stats" => stats
          }
        )
      end

      def format_binding(binding)
        return "nil" unless binding
        "#{binding.source_collection}/#{binding.job_identity}/#{binding.record_version}"
      end

      def inspect_value(value)
        case value
        when nil then "nil"
        when String then value.length > 96 ? "#{value[0, 96]}...(#{value.length} chars)" : value
        else JSON.generate(value)
        end
      end
    end

    # Process-wide service used by the Web endpoints. The desktop/test
    # harness may replace it with an explicitly wired service.
    @web_service = nil

    def self.web_service
      @web_service
    end

    def self.web_service=(service)
      @web_service = service
    end

    def self.reset_web_service!
      @web_service = nil
    end
  end
end
