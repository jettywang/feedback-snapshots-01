module SemanticLogger
  # Optional retention policy for the fields of a log entry.
  #
  # Some entries carry data that may only be kept for a limited time, such as a tenant's business
  # fields. Such an entry can wait a long time on a queue, so its retention is judged when it is
  # actually written, not when it was logged: a formatter that runs later sees the withheld view.
  #
  # Nothing changes until a policy is set (see SemanticLogger.retention_policy=). The entry keeps
  # the values it was logged with, so approved internal code can still read them (see
  # Log#approved_value), while every appender and formatter is given a view in which an expired
  # restricted field is replaced by a marker (see Log#retained_view).
  module Retention
    # Replaces a restricted value that may no longer be written.
    WITHHELD = "[WITHHELD]".freeze

    # The Hash written in place of an expired Hash field, so that a formatter that expects a Hash
    # still works, and the withheld field stays visible as evidence.
    WITHHELD_HASH = {retention: WITHHELD}.freeze

    # The fields a policy can restrict, all of which a formatter may write.
    FIELDS = %i[message payload tags named_tags context captures dimensions exception backtrace call_site].freeze

    # The fields that hold keyed data, and that a policy restricts by default.
    DEFAULT_FIELDS = %i[payload named_tags context dimensions].freeze

    # The most receipts a policy keeps, so that a long-running process does not grow without bound.
    MAX_RECEIPTS = 1_000

    # Returns [Integer|nil] the next event id, unique within this process, so that two entries with
    # the same text and the same logger name can still be told apart in a receipt.
    #
    # Nil in a Ractor other than the main one, which may not set the instance variable that holds
    # the counter. Such an entry is given its id when the main Ractor receives it (see
    # RactorCopy.unpack), and a receipt is only ever recorded there.
    def self.next_event_id
      return if RactorSupport.other_ractor?

      @event_ids ||= Concurrent::AtomicFixnum.new
      @event_ids.increment
    end

    # Returns the value written in place of the supplied restricted field once it has expired.
    # A keyed field is replaced with WITHHELD_HASH, tags with an Array holding WITHHELD, an
    # exception, backtrace, or call site with nil, and any other value with WITHHELD itself.
    def self.withhold_value(field, value)
      return value if value.nil?

      case field
      when :payload, :named_tags, :context, :captures, :dimensions
        WITHHELD_HASH
      when :tags
        [WITHHELD].freeze
      when :exception, :backtrace, :call_site
        nil
      else
        WITHHELD
      end
    end

    # Whether the field holds anything to withhold.
    def self.present?(value)
      return false if value.nil?

      value.respond_to?(:empty?) ? !value.empty? : true
    end

    # Returns the current time, from the policy that applies to the supplied entry when it has a
    # clock, such as a fake clock in a test, or the system time otherwise.
    def self.now(log = nil)
      log&.retention&.policy&.now || Time.now
    end

    # Internal: records the receipt for the supplied status.
    def self.record(log, appender, at: nil, status: :written, error: nil)
      terms = log.retention
      return unless terms

      terms.policy&.record(log.retention_receipt(appender: appender, at: at, status: status, error: error))
    end

    # Internal: writes the entry to the appender as the view it may write now, then records the
    # receipt for that write. Called on the thread that writes, so an entry that waited on a queue,
    # or is written again after a failure, is judged at the moment of the write.
    #
    # A batch is written once, through the appender's #batch, with each entry's view in it.
    #
    # A fan-out collection (Appenders), and the proxy of an asynchronous appender, are not
    # destinations: they hand the entries on, and the appender that actually writes each one takes
    # its view and records its receipt then. Passing the entry on unchanged is also what lets a
    # queued entry be judged after its wait, not when it was queued.
    def self.write(appender, log, batch: false)
      if log.is_a?(Array)
        # Nothing to decide when no entry has a policy: hand them on exactly as before, so logging
        # without a retention policy pays only this check. A custom appender may be given entries of
        # its own, which have no retention, and are passed through unchanged.
        retained = log.select { |entry| entry.respond_to?(:retention) && entry.retention }
        return appender.batch(log) if retained.empty? || !destination?(appender)

        views = log.map { |entry| entry.respond_to?(:retained_view) ? entry.retained_view : entry }
        appender.batch(views)
        retained.each { |entry| record(entry, appender, at: entry.retention.now) }
      else
        return appender.log(log) unless log.respond_to?(:retention) && log.retention
        return appender.log(log) unless destination?(appender)

        appender.log(log.retained_view)
        record(log, appender, at: log.retention.now)
      end
      nil
    end

    # Whether the appender writes to a destination of its own, rather than fanning entries out
    # (Appenders) or queueing them for another appender (Appender::Async).
    def self.destination?(appender)
      return false if defined?(Appenders) && appender.is_a?(Appenders)
      return false if defined?(Appender::Async) && appender.is_a?(Appender::Async)

      true
    end

    # Internal: records that the entries were not written, such as when their destination failed or
    # the appender was closed, so the failure evidence follows the same policy.
    def self.discarded(logs, appender, exception = nil, status: :discarded)
      Array(logs).each do |log|
        next unless log.retention

        record(log, appender, at: now(log), status: status, error: exception)
      end
      nil
    end

    # Returns [String|nil] the class name of the exception, without asking it for its message,
    # which may hold restricted data.
    def self.exception_name(exception)
      exception ? Utils.exception_name(exception) : nil
    end

    # An exception reported in place of one that may quote an entry's restricted fields, such as a
    # serializer error that embeds the value it could not write. It keeps the original class name,
    # so the category of the failure is still visible, but not its message or backtrace.
    class WithheldError < StandardError; end

    # Returns the exception to report for a failure writing the entry: the exception itself while
    # the entry is within its window, otherwise a WithheldError naming the original class. Nil stays
    # nil.
    def self.failure_for(log, exception)
      return exception unless exception && log&.retention_expired?

      # Name the underlying cause when the appender wrapped the error for the formatter, since that
      # is the category of the failure, and leave out both messages, which can quote the content.
      cause = exception.cause
      name  = cause ? "#{exception_name(exception)}: #{exception_name(cause)}" : exception_name(exception)
      WithheldError.new("#{name} (details withheld by retention)")
    end

    # The retention window of one entry: when its restricted data was approved, and when that
    # approval ends, together with the fields it covers.
    class Terms
      attr_reader :policy, :fields, :approved_at, :expires_at

      def initialize(policy:, fields:, approved_at:, expires_at:)
        @policy      = policy
        @fields      = fields
        @approved_at = approved_at
        @expires_at  = expires_at
      end

      # The current time, from the policy's clock when it has one.
      def now = @policy&.now || Time.now

      # Whether the restricted fields may no longer be written at the supplied time.
      def expired?(at = now) = at >= @expires_at

      # Returns [Terms] a copy without the policy, for an entry sent to another Ractor: the times
      # and fields stay, so the receiving process withholds on the same terms, but the policy, which
      # holds a clock and the receipts, is not copied.
      def detached
        self.class.new(policy: nil, fields: @fields, approved_at: @approved_at, expires_at: @expires_at)
      end

      def to_h
        {approved_at: @approved_at, expires_at: @expires_at, fields: @fields}
      end
    end

    # A record of what the policy decided for one entry when it was written, failed, or discarded.
    #
    # It keeps only the event's identity and category, which do not reveal restricted values: the
    # event id, logger name, level, and logged time. `withheld` names the restricted fields that
    # were replaced in that write, when any.
    class Receipt
      attr_reader :event_id, :status, :name, :level, :logged_at,
                  :approved_at, :expires_at, :at, :withheld, :appender, :appender_class, :error

      def initialize(event_id:, status:, name:, level:, logged_at:, approved_at:, expires_at:, at:,
                     withheld:, appender:, appender_class:, error: nil)
        @event_id       = event_id
        @status         = status
        @name           = name
        @level          = level
        @logged_at      = logged_at
        @approved_at    = approved_at
        @expires_at     = expires_at
        @at             = at
        @withheld       = withheld.freeze
        @appender       = appender
        @appender_class = appender_class
        @error          = error
      end

      # Whether any restricted field was withheld from this write.
      def withheld? = !@withheld.empty?

      def to_h
        {event_id: @event_id, status: @status, name: @name, level: @level, logged_at: @logged_at,
         approved_at: @approved_at, expires_at: @expires_at, at: @at, withheld: @withheld,
         appender: @appender, appender_class: @appender_class, error: @error}
      end

      def inspect
        "#<SemanticLogger::Retention::Receipt event_id=#{@event_id} status=#{@status} " \
          "withheld=#{@withheld.inspect}>"
      end
    end

    # The optional retention convention: which fields are restricted, how long they may be kept
    # after their approval, and the receipts of what was actually written.
    #
    # Parameters
    #   fields: [Array<Symbol>]
    #     The entry fields whose values may no longer be written once the window has passed.
    #     Any of Retention::FIELDS.
    #     Default: Retention::DEFAULT_FIELDS (payload, named_tags, context, and dimensions)
    #
    #   retain_for: [Numeric]
    #     Seconds the restricted fields may be kept after they were approved.
    #
    #   approved_at: [Time|#call|nil]
    #     When the restricted data was approved for retention, or an object that returns it given
    #     the entry. Default: the entry's time, which is when it was logged.
    #
    #   clock: [#call|nil]
    #     Returns the current time, for tests that use a fake clock.
    #     Default: Time.now
    #
    #   max_receipts: [Integer]
    #     The number of receipts to keep (see #receipts).
    #     Default: MAX_RECEIPTS
    class Policy
      def initialize(fields: DEFAULT_FIELDS, retain_for:, approved_at: nil, clock: nil, max_receipts: MAX_RECEIPTS)
        unless fields.is_a?(Array) && fields.all? { |field| FIELDS.include?(field) }
          raise(ArgumentError, "Expected retention fields as an Array of #{FIELDS.inspect}, not #{fields.inspect}")
        end
        unless retain_for.is_a?(Numeric) && retain_for >= 0
          raise(ArgumentError, "Expected retain_for as a non-negative number of seconds, not #{retain_for.inspect}")
        end
        if approved_at && !approved_at.is_a?(Time) && !approved_at.respond_to?(:call)
          raise(ArgumentError, "Expected approved_at as a Time or an object that returns one")
        end
        unless clock.nil? || clock.respond_to?(:call)
          raise(ArgumentError, "Expected clock as an object that returns the current time")
        end
        unless max_receipts.is_a?(Integer) && max_receipts >= 0
          raise(ArgumentError, "Expected max_receipts as a non-negative Integer")
        end

        @fields       = fields.dup.freeze
        @retain_for   = retain_for
        @approved_at  = approved_at
        @clock        = clock
        @max_receipts = max_receipts
        @receipts     = Concurrent::Array.new
      end

      # Returns the fields whose values may no longer be written once the window has passed.
      attr_reader :fields

      # Returns the number of seconds the restricted fields may be kept after approval.
      attr_reader :retain_for

      # Returns the configured approval time, a Time or an object that returns one.
      attr_reader :approved_at

      # Returns the configured clock, or nil for Time.now.
      attr_reader :clock

      # Returns the current time.
      def now = @clock ? @clock.call : Time.now

      # Returns [Array<Receipt>] a copy of the receipts kept, oldest first.
      def receipts = @receipts.to_a

      # Returns [Terms] the retention window of the supplied entry.
      def terms_for(log)
        approved = @approved_at
        approved = approved.call(log) if approved.respond_to?(:call)
        # By default an entry is approved when it is logged, on the same clock as the policy, so a
        # fake clock in a test and the window it measures stay on one timeline.
        approved ||= now
        raise(ArgumentError, "Expected approved_at for #{log.name} to be a Time") unless approved.is_a?(Time)

        Terms.new(policy: self, fields: @fields, approved_at: approved, expires_at: approved + @retain_for)
      end

      # Clears the receipts, such as between tests.
      def clear_receipts
        @receipts.clear
        self
      end

      # Returns the receipts of the event with the supplied id, which lets an internal reader follow
      # one event to each appender, and to its failure, by id rather than by message text.
      def receipts_for(event_id) = @receipts.to_a.select { |receipt| receipt.event_id == event_id }

      # Internal: keeps a receipt, dropping the oldest once max_receipts are held.
      def record(receipt)
        return unless receipt

        @receipts << receipt
        @receipts.shift while @receipts.size > @max_receipts
        receipt
      end
    end
  end
end
