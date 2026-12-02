# frozen_string_literal: true

require "zlib"

module Sidekiq
  ##
  # Purpose-aware disclosure controls for failed jobs.
  #
  # A single failure event is consumed for different purposes and the same
  # serialized job hash travels through all of them:
  #
  # * The retry mechanism reads the original job payload, especially
  #   +args+, which must stay complete so a retry can run the job again.
  # * The background API, the Web UI and routine on-call/ticket summaries
  #   are public channels. They receive only the redacted rendering of the
  #   exception message and backtrace plus an allowlisted summary.
  # * Explicitly approved internal observers (error and death handlers wired
  #   to an internal diagnostic sink) receive the original exception and
  #   context, including any fictional diagnostic marker.
  #
  # +Policy#redact+ is the single disclosure decision used by every public
  # rendering: the error fields persisted in the retry and dead sets,
  # +Sidekiq::JobRecord+ reads, +Summary+ records and the built-in processor
  # reports (including reports produced when a handler itself fails).
  module Disclosure
    REDACTION = "[REDACTED]"

    STAGE_RETRY = "retry"
    STAGE_DEAD = "dead"
    STAGE_DISCARDED = "discarded"
    STAGE_DEATH = "death"

    # Conservative detectors for internal data which must never reach a
    # public channel. Applications add their own markers and patterns via
    # {Policy.new(patterns: ...)} or +config[:disclosure]+.
    DEFAULT_PATTERNS = [
      # PEM encoded private keys / certificates.
      /-----BEGIN [A-Z0-9 ]*(?:PRIVATE|CERTIFICATE) KEY-----.*?-----END [A-Z0-9 ]*(?:PRIVATE|CERTIFICATE) KEY-----/m,
      # Labeled secrets, e.g. +token=...+, +api_key: "..."+,
      # +"api_key" => "..."+ or +password=...+.
      /(?i)(?:api[_\-]?key|access[_\-]?key|client[_\-]?secret|secret|token|auth[_\-]?token|password|passwd|pwd|credential|credentials|authorization|bearer)\s*["']?\s*(?:=>|:|=)\s*["']?[^\s"',;}\])]+/,
      # HTTP authorization scheme credentials.
      /(?i)\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+\/]+=*/,
      # Convention marked internal diagnostics, e.g.
      # INTERNAL-DIAG-MARKER-... or SECRET-MARKER-....
      /\b(?:INTERNAL|DIAG|DLP|FORENSIC|SECRET|PRIVATE|CONFIDENTIAL|MARKER)[-_][A-Z0-9][A-Z0-9_-]{4,}\b/,
      # Long hex tokens such as API keys or digests.
      /\b[a-fA-F0-9]{32,}\b/
    ].freeze

    # Hash keys whose values are always treated as secret when a context or
    # job hash is rendered through a public report.
    SENSITIVE_KEY_PATTERN = /\A(?:api[_\-]?key|access[_\-]?key|client[_\-]?secret|secret|token|auth[_\-]?token|password|passwd|pwd|credential|credentials|authorization|private[_\-]?key|cookie|session(?:[_\-]?id)?|otp|ssn)\z/i

    @policy = nil

    class << self
      # The process-wide default policy. A {Sidekiq::Config} may carry its
      # own policy via +config.disclosure=+.
      def policy
        @policy ||= Policy.default
      end

      def policy=(new_policy)
        @policy = new_policy
      end

      # Apply the current (or explicitly supplied) disclosure decision to a
      # free-text fragment.
      def redact(text, policy: nil)
        (policy || self.policy).redact(text)
      end

      def redact_backtrace(lines, policy: nil)
        (policy || self.policy).redact_backtrace(lines)
      end

      # Deep-redact a context/hash/array structure for public logging.
      def redact_context(context, policy: nil)
        (policy || self.policy).redact_value(context)
      end

      # Render an exception for a public processor report using the same
      # disclosure decision as persisted error fields and summaries.
      def render_exception(exception, policy:, full: false)
        Policy.render_exception(exception, policy, full: full)
      end

      # Decode a compressed backtrace as stored by +Sidekiq::JobRetry+ /
      # read by +Sidekiq::JobRecord+. Returns +nil+ for absent or corrupt
      # data.
      def decompress_backtrace(value)
        return nil if value.nil? || value.to_s.empty?

        strict_base64_decoded = value.unpack1("m")
        inflated = Zlib::Inflate.inflate(strict_base64_decoded)
        Sidekiq.load_json(inflated)
      rescue ::StandardError
        nil
      end
    end

    # A disclosure policy is the consistent decision boundary for one
    # deployment. Patterns are applied in order to every public text
    # fragment; matching substrings are replaced with {REDACTION}.
    class Policy
      attr_reader :patterns, :redaction
      attr_accessor :enabled

      def initialize(patterns: nil, redaction: REDACTION, enabled: true)
        @patterns = Array(patterns || Sidekiq::Disclosure::DEFAULT_PATTERNS).map do |pattern|
          pattern.is_a?(Regexp) ? pattern.dup : pattern
        end
        @redaction = redaction
        @enabled = enabled
      end

      def enabled?
        @enabled == true
      end

      # The default policy with the built-in detectors.
      def self.default
        new
      end

      # Apply the disclosure decision to a string. Non-strings are converted
      # with +to_s+. The transformation is idempotent: already redacted
      # output stays stable.
      def redact(text)
        return text unless enabled?
        return nil if text.nil?

        result = text.to_s
        result = result.scrub if result.respond_to?(:scrub) && !result.valid_encoding?

        @patterns.each do |pattern|
          result = apply_pattern(result, pattern)
        end
        result
      end

      # Redact every backtrace line, preserving the array shape. +nil+ input
      # yields +nil+.
      def redact_backtrace(lines)
        return nil if lines.nil?

        Array(lines).map { |line| redact(line) }
      end

      # Recursively redact structured context. Hash keys matching
      # {SENSITIVE_KEY_PATTERN} have their whole value withheld; string
      # values pass through {#redact}. The returned structure has the same
      # shape as the input so existing report contracts keep working.
      def redact_value(value, key: nil)
        if key && SENSITIVE_KEY_PATTERN.match?(key.to_s)
          @redaction
        elsif value.is_a?(Hash)
          value.each_with_object({}) do |(entry_key, entry_value), memo|
            memo[entry_key] = redact_value(entry_value, key: entry_key)
          end
        elsif value.is_a?(Array)
          value.map { |entry| redact_value(entry) }
        elsif value.is_a?(String)
          redact(value)
        else
          value
        end
      end

      def redact_context(context)
        redact_value(context)
      end

      # Render an exception as a restricted report line (or multi-line
      # report including the backtrace).
      def render_exception(exception, full: false)
        self.class.render_exception(exception, self, full: full)
      end

      def self.render_exception(exception, policy, full: false)
        message = safe_message(exception)
        message = policy.redact(message)[0, 10_000]

        if full
          lines = policy.redact_backtrace(exception.respond_to?(:backtrace) ? exception.backtrace : nil) || []
          "#{exception.class}: #{message}\n#{lines.join("\n")}"
        else
          "#{exception.class}: #{message}"
        end
      end

      def self.safe_message(exception)
        exception.message.to_s[0, 10_000]
      rescue ::StandardError
        "!!! ERROR MESSAGE THREW AN ERROR !!!"
      end

      private

      def apply_pattern(result, pattern)
        case pattern
        when Regexp
          result.gsub(pattern) { @redaction }
        when Proc
          pattern.call(result)
        else
          result.gsub(pattern.to_s, @redaction)
        end
      end
    end

    # The routine on-call / shareable forensic record for one failure stage
    # of a job. It is allowlisted (it never carries job +args+) and every
    # free-text field is already passed through the disclosure policy.
    #
    # Records for one retry generation share the same +jid+ and +failed_at+
    # and are distinguished by +stage+ and +attempt+, so a ticket can trace
    # every retry and the final dead failure to the same job.
    Summary = Data.define(
      :jid,
      :stage,
      :attempt,
      :retry_count,
      :queue,
      :job_class,
      :error_class,
      :error_message,
      :error_backtrace,
      :failed_at,
      :retried_at,
      :correlation_key,
      :recorded_at
    ) do
      def to_h
        super.to_h
      end

      def to_json(*)
        Sidekiq.dump_json(to_h)
      end

      # Build a public summary from a job hash or a {Sidekiq::JobRecord}.
      #
      # @param record [Hash, Sidekiq::JobRecord] the persisted job payload
      # @param stage [String] the failure stage (+retry+, +dead+, ...)
      # @param policy [Policy, nil] disclosure policy, defaults to the current one
      # @param backtrace [Array<String>, nil] explicit redacted backtrace lines
      def self.build(record, stage:, policy: nil, backtrace: nil, recorded_at: nil)
        policy ||= Sidekiq::Disclosure.policy
        item = record.is_a?(Hash) ? record : record.respond_to?(:item) ? record.item : record
        item ||= {}

        retry_count = item["retry_count"]
        attempt = (retry_count.is_a?(Integer) ? retry_count : 0) + 1
        stage = stage.to_s
        jid = item["jid"]
        bt = backtrace
        bt ||= Sidekiq::Disclosure.decompress_backtrace(item["error_backtrace"])
        bt = policy.redact_backtrace(bt) if bt

        job_class = if record.respond_to?(:display_class)
          record.display_class
        else
          item["display_class"] || item["class"]
        end

        new(
          jid: jid,
          stage: stage,
          attempt: attempt,
          retry_count: retry_count,
          queue: item["queue"],
          job_class: job_class,
          error_class: item["error_class"],
          error_message: policy.redact(item["error_message"]),
          error_backtrace: bt,
          failed_at: item["failed_at"],
          retried_at: item["retried_at"],
          correlation_key: [jid, stage, retry_count.nil? ? "initial" : retry_count].join(":"),
          recorded_at: recorded_at || ::Process.clock_gettime(::Process::CLOCK_REALTIME, :millisecond)
        )
      end
    end

    # The internal diagnostic record for an approved observer. Unlike
    # {Summary}, it retains the original exception message/backtrace and the
    # full job context (including complete arguments). It must only be
    # handed to handlers explicitly trusted with internal diagnostics.
    Diagnostic = Data.define(:jid, :stage, :error_class, :message, :backtrace, :job, :recorded_at) do
      def self.build(exception, context = {}, stage: nil, recorded_at: nil)
        job = context.is_a?(Hash) ? (context[:job] || context["job"]) : nil
        jid = job.is_a?(Hash) ? job["jid"] : nil
        backtrace = exception.respond_to?(:backtrace) ? exception.backtrace : nil

        new(
          jid: jid,
          stage: stage,
          error_class: exception.class.name,
          message: Policy.safe_message(exception),
          backtrace: backtrace ? backtrace.dup : nil,
          job: job,
          recorded_at: recorded_at || ::Process.clock_gettime(::Process::CLOCK_REALTIME, :millisecond)
        )
      end

      def to_h
        super.to_h
      end
    end

    # A thread-safe in-memory collector for forensic records and diagnostics.
    # Tests and in-process doubles use it; production deployments typically
    # forward {Summary} records to a ticket/forensic sink via
    # +config.public_summary_handlers+.
    class Ledger
      def initialize
        @records = []
        @mutex = Mutex.new
      end

      def <<(record)
        @mutex.synchronize { @records << record }
        record
      end

      def records
        @mutex.synchronize { @records.dup }
      end

      alias to_a records

      def size
        records.size
      end

      def empty?
        records.empty?
      end

      def for_jid(jid)
        records.select { |record| record.respond_to?(:jid) && record.jid == jid }
      end

      def clear!
        @mutex.synchronize { @records.clear }
      end
    end
  end
end
