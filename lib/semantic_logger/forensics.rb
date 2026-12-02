require "monitor"

module SemanticLogger
  # Optional, opt-in forensic recording of the delivery pipeline.
  #
  # The normal logging order and behaviour are unchanged. When recording is enabled with
  # `SemanticLogger.enable_forensics!` (or `SemanticLogger::Forensics.enable!`), this ledger keeps
  # independent evidence for every `Log` entry and every destination appender it reaches, at the
  # real boundaries of the pipeline:
  #
  #   generated         The `Log` object was created on the application thread (`Log#time`).
  #   enqueued          The entry was accepted into a `QueueProcessor` inbox: the main pipeline
  #                     queue, or an individual `async: true` appender's own queue.
  #   routed            `Appenders#log` selected one registered appender for the entry.
  #   attempt_started   A worker is about to call the destination appender's `#log` or `#batch`
  #                     (the moment a write actually begins).
  #   attempt_confirmed That call returned without raising: the destination accepted the write.
  #   attempt_failed    That call raised, with the exception class and message.
  #   discarded         The entry was dropped or counted failed without a confirmed write.
  #
  # Every `Log` receives a process-unique `#forensic_id` when it is created. The id is assigned from
  # a monotonic sequence and never derived from the message text, so two events that render the same
  # text have distinct identities and never share a receipt. A receipt is keyed by
  # `[event id, appender identity]`; a late result, a retry, or a recovery only updates the receipt
  # of the specific event and the specific actual destination it belongs to.
  #
  # Recording is off by default. Every hook fails closed: any error inside the recorder is swallowed
  # and can never change or interrupt logging. The ledger is an in-memory diagnostic buffer; call
  # `SemanticLogger::Forensics.reset!` between investigations.
  module Forensics
    # One append-only observation of a pipeline boundary.
    class Event
      attr_reader :seq, :kind, :event_id, :at, :monotonic, :layer,
                  :appender_key, :appender_name, :appender_class,
                  :attempt, :detail

      def initialize(seq:, kind:, event_id:, at:, monotonic:, layer: nil,
                     appender_key: nil, appender_name: nil, appender_class: nil,
                     attempt: nil, detail: {})
        @seq            = seq
        @kind           = kind
        @event_id       = event_id
        @at             = at
        @monotonic      = monotonic
        @layer          = layer
        @appender_key   = appender_key
        @appender_name  = appender_name
        @appender_class = appender_class
        @attempt        = attempt
        @detail         = detail.dup.freeze
      end

      def to_h
        {seq: @seq, kind: @kind, event_id: @event_id, at: @at, monotonic: @monotonic,
         layer: @layer, appender_key: @appender_key, appender_name: @appender_name,
         appender_class: @appender_class, attempt: @attempt, detail: @detail}
      end

      def inspect
        "#<SemanticLogger::Forensics::Event seq=#{@seq} kind=#{@kind} " \
          "event_id=#{@event_id} appender=#{@appender_name.inspect}>"
      end
    end

    # The identity of one logged event, kept separate from its visible text.
    class Trace
      attr_reader :id, :generated_at, :generated_monotonic
      attr_accessor :message, :level, :logger_name,
                    :enqueued_at, :enqueued_monotonic, :enqueue_seq

      def initialize(id:, log:)
        @id                   = id
        @message              = log.message.to_s
        @level                = log.level
        @logger_name          = log.name
        @generated_at         = log.time
        @generated_monotonic  = log.created_monotonic
        @enqueued_at          = nil
        @enqueued_monotonic   = nil
        @enqueue_seq          = nil
      end

      # The message is assigned after the `Log` is constructed, so refresh the snapshot at the
      # first boundary that carries the populated entry. The stored text is a snapshot: later
      # mutation of the `Log` cannot rewrite the evidence.
      def refresh(log)
        @message     = log.message.to_s if log.message && !log.message.to_s.empty?
        @level       = log.level
        @logger_name = log.name
      end

      def mark_enqueued(event)
        return unless @enqueued_at.nil?

        @enqueued_at        = event.at
        @enqueued_monotonic = event.monotonic
        @enqueue_seq        = event.seq
      end

      def to_h
        {id: @id, message: @message, level: @level, logger_name: @logger_name,
         generated_at: @generated_at, generated_monotonic: @generated_monotonic,
         enqueued_at: @enqueued_at, enqueued_monotonic: @enqueued_monotonic,
         enqueue_seq: @enqueue_seq}
      end
    end

    # One write attempt to one destination appender (an initial send or a retry/resend).
    class Attempt
      attr_reader :number, :started_at, :started_monotonic, :ended_at,
                  :monotonic_duration, :outcome, :error_class, :error_message

      def initialize(number:, started_at:, started_monotonic:)
        @number             = number
        @started_at         = started_at
        @started_monotonic  = started_monotonic
        @ended_at           = nil
        @monotonic_duration = nil
        @outcome            = :open
        @error_class        = nil
        @error_message      = nil
      end

      def confirm!(ended_at:, ended_monotonic:)
        @ended_at           = ended_at
        @monotonic_duration = ended_monotonic - @started_monotonic
        @outcome            = :confirmed
      end

      def fail!(ended_at:, ended_monotonic:, exception:)
        @ended_at           = ended_at
        @monotonic_duration = ended_monotonic - @started_monotonic
        @outcome            = :failed
        @error_class        = exception&.class&.name
        @error_message      = exception ? Utils.exception_message(exception) : nil
      end

      def to_h
        {number: @number, started_at: @started_at, started_monotonic: @started_monotonic,
         ended_at: @ended_at, monotonic_duration: @monotonic_duration, outcome: @outcome,
         error_class: @error_class, error_message: @error_message}
      end
    end

    # The acknowledgement segment for one event at one actual destination appender.
    #
    # A receipt is independent of the message text and of every other event's receipt: two events
    # with identical messages get two receipts, and retries of one event append attempts to its own
    # receipt only.
    class Receipt
      attr_reader :event_id, :appender_key, :appender_name, :appender_class,
                  :appender_id, :mode, :attempts
      attr_accessor :status, :routed_at, :routed_monotonic,
                    :started_at, :started_monotonic,
                    :confirmed_at, :confirmed_monotonic,
                    :failed_at, :failed_monotonic,
                    :last_error_class, :last_error_message

      def initialize(event_id:, identity:, mode: nil)
        @event_id           = event_id
        @appender_key       = identity[:key]
        @appender_id        = identity[:key]
        @appender_name      = identity[:name]
        @appender_class     = identity[:class_name]
        @mode               = mode
        @attempts           = []
        @status             = :routed
        @routed_at          = nil
        @routed_monotonic   = nil
        @started_at         = nil
        @started_monotonic  = nil
        @confirmed_at       = nil
        @confirmed_monotonic = nil
        @failed_at          = nil
        @failed_monotonic   = nil
        @last_error_class   = nil
        @last_error_message = nil
      end

      def attempt_count = @attempts.size

      def confirmed? = @status == :confirmed

      def failed? = @status == :failed

      def in_progress? = @status == :in_progress

      def discarded? = @status == :discarded

      def start_attempt(at:, monotonic:)
        attempt = Attempt.new(number: @attempts.size + 1, started_at: at, started_monotonic: monotonic)
        @attempts << attempt
        @status            = :in_progress
        @started_at      ||= at
        @started_monotonic ||= monotonic
        attempt
      end

      def confirm_attempt(at:, monotonic:)
        @attempts.last&.confirm!(ended_at: at, ended_monotonic: monotonic)
        @status              = :confirmed
        @confirmed_at        = at
        @confirmed_monotonic = monotonic
      end

      def fail_attempt(at:, monotonic:, exception:)
        @attempts.last&.fail!(ended_at: at, ended_monotonic: monotonic, exception: exception)
        @status             = :failed
        @failed_at          = at
        @failed_monotonic   = monotonic
        @last_error_class   = exception&.class&.name
        @last_error_message = exception ? Utils.exception_message(exception) : nil
      end

      def mark_discarded
        @status = :discarded
      end

      def to_h
        {event_id: @event_id, appender_key: @appender_key, appender_name: @appender_name,
         appender_class: @appender_class, appender_id: @appender_id, mode: @mode,
         status: @status, routed_at: @routed_at, started_at: @started_at,
         confirmed_at: @confirmed_at, confirmed_monotonic: @confirmed_monotonic,
         failed_at: @failed_at, failed_monotonic: @failed_monotonic,
         attempt_count: @attempts.size, last_error_class: @last_error_class,
         last_error_message: @last_error_message, attempts: @attempts.map(&:to_h)}
      end
    end

    # Thread-safe in-memory store of traces, receipts and the append-only timeline.
    #
    # All mutation happens under one mutex. The recorder is only touched at pipeline boundaries and
    # never holds the lock while an appender writes, so a blocked appender never blocks recording.
    class Ledger
      def initialize
        @monitor   = Monitor.new
        @condition = @monitor.new_cond
        @enabled   = false
        @seq       = 0
        @events    = []
        @traces    = {}
        @receipts  = {}
      end

      def enabled? = @enabled

      def enable!
        @monitor.synchronize { @enabled = true }
        self
      end

      def disable!
        @monitor.synchronize { @enabled = false }
        self
      end

      # Clear every trace, receipt and timeline event. Recording stays enabled.
      def reset!
        @monitor.synchronize do
          @seq = 0
          @events.clear
          @traces.clear
          @receipts.clear
          @condition.broadcast
        end
        self
      end

      # --- Query API ---------------------------------------------------------

      # The full append-only timeline, in the order boundaries were observed.
      def records
        @monitor.synchronize { @events.dup }
      end
      alias events records

      # Every event trace, in first-seen order.
      def traces
        @monitor.synchronize { @traces.values.dup }
      end

      # Every per-event, per-appender receipt.
      def receipts
        @monitor.synchronize { @receipts.values.dup }
      end

      def trace(event_id)
        @monitor.synchronize { @traces[event_id] }
      end

      # Receipt for one event at one appender. `appender` may be the appender object (or its
      # `Appender::Async` proxy), its stable key (`#object_id`), or the appender name/class String.
      def receipt(event_id, appender)
        key = resolve_appender_key(appender)
        @monitor.synchronize { @receipts[[event_id, key]] }
      end

      def receipts_for(event_id)
        @monitor.synchronize { @receipts.values.select { |receipt| receipt.event_id == event_id } }
      end

      # Timeline events filtered by any of `event_id:`, `kind:` (Symbol or String), or `appender:`
      # (object, key, or name).
      def timeline(event_id: nil, kind: nil, appender: nil)
        kind = kind.to_sym if kind
        key  = appender_key_for(appender) if appender
        @monitor.synchronize do
          @events.select do |event|
            (event_id.nil? || event.event_id == event_id) &&
              (kind.nil? || event.kind == kind) &&
              (key.nil? || event.appender_key == key)
          end
        end
      end

      # All traces whose captured message text is exactly `message`. Identical text yields one trace
      # per distinct event id.
      def by_message(message)
        @monitor.synchronize { @traces.values.select { |trace| trace.message == message } }
      end

      # Wait until `predicate` returns truthy or `timeout` seconds elapse. Returns the predicate
      # result (truthy) or false on timeout. Used by tests and diagnostics to wait on evidence
      # without wall-clock sleeps. The predicate may use the thread-safe query methods: the monitor
      # is reentrant for the waiting thread.
      def wait_for(timeout: 5, &predicate)
        raise ArgumentError, "Forensics::Ledger#wait_for requires a block" unless block_given?

        deadline = monotonic_now + timeout
        @monitor.synchronize do
          loop do
            return true if predicate.call

            remaining = deadline - monotonic_now
            return false if remaining <= 0

            @condition.wait(remaining)
          end
        end
      end

      # A human-readable forensic report: the timeline with the event identity, target appender and
      # outcome of every boundary.
      def report
        @monitor.synchronize do
          lines = ["SemanticLogger forensic ledger: #{@events.size} events, " \
                   "#{@traces.size} traces, #{@receipts.size} receipts"]
          @events.each do |event|
            lines << format_event(event)
          end
          lines << ""
          @receipts.values.sort_by { |r| [r.event_id, r.appender_name.to_s] }.each do |receipt|
            lines << format_receipt(receipt)
          end
          lines.join("\n")
        end
      end

      # --- Instrumentation hooks (called by the pipeline) -------------------

      def note_generated(log)
        return unless @enabled

        @monitor.synchronize do
          trace_for_locked(log)
          at, mono = now_pair
          append_event_locked(:generated, log.forensic_id, at, mono, layer: :caller,
                              detail: {level: log.level, logger: log.name})
        end
      end

      def note_enqueued(log, appender:, layer: nil, queue_size: nil)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(appender)
        layer  ||= appender.is_a?(SemanticLogger::Appenders) ? :pipeline : :appender

        @monitor.synchronize do
          trace = trace_for_locked(log)
          at, mono = now_pair
          event = append_event_locked(:enqueued, log.forensic_id, at, mono, layer: layer,
                                      identity: identity, detail: {queue_size: queue_size})
          trace.mark_enqueued(event)
        end
      end

      def note_routed(log, entry:)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(entry)
        mode     = entry.is_a?(SemanticLogger::Appender::Async) ? :async_queue : :inline

        @monitor.synchronize do
          trace_for_locked(log)
          receipt = receipt_for_locked(log.forensic_id, identity, mode: mode)
          at, mono = now_pair
          receipt.routed_at    ||= at
          receipt.routed_monotonic ||= mono
          append_event_locked(:routed, log.forensic_id, at, mono, layer: :fanout,
                              identity: identity, attempt: receipt.attempt_count,
                              detail: {entry_class: entry.class.name, async_proxy: identity[:proxy]})
        end
      end

      def note_attempt_started(log, appender:, mode:)
        record_attempt(log, appender, mode)
      end

      def note_attempt_confirmed(log, appender:, mode:)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(appender)
        @monitor.synchronize do
          receipt = receipt_or_create_locked(log.forensic_id, identity, mode)
          at, mono = now_pair
          receipt.confirm_attempt(at: at, monotonic: mono)
          attempt_number = receipt.attempts.last&.number
          append_event_locked(:attempt_confirmed, log.forensic_id, at, mono,
                              layer: write_layer(appender, mode), identity: identity,
                              attempt: attempt_number,
                              detail: {mode: mode,
                                       duration_s: receipt.attempts.last&.monotonic_duration})
        end
      end

      def note_attempt_failed(log, appender:, exception:, mode:)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(appender)
        @monitor.synchronize do
          receipt = receipt_or_create_locked(log.forensic_id, identity, mode)
          at, mono = now_pair
          receipt.fail_attempt(at: at, monotonic: mono, exception: exception)
          attempt_number = receipt.attempts.last&.number
          append_event_locked(:attempt_failed, log.forensic_id, at, mono,
                              layer: write_layer(appender, mode), identity: identity,
                              attempt: attempt_number,
                              detail: {mode: mode, error_class: exception&.class&.name,
                                       error_message: exception ? Utils.exception_message(exception) : nil})
        end
      end

      def note_discarded(log, appender:, exception: nil, reason: nil)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(appender)
        @monitor.synchronize do
          receipt = receipt_or_create_locked(log.forensic_id, identity, nil)
          receipt.mark_discarded
          at, mono = now_pair
          append_event_locked(:discarded, log.forensic_id, at, mono, layer: :write,
                              identity: identity,
                              detail: {reason: reason, error_class: exception&.class&.name,
                                       error_message: exception ? Utils.exception_message(exception) : nil})
        end
      end

      # Batch boundaries record one attempt per entry in the batch, so each event keeps its own
      # receipt even when the appender writes them together.
      def note_batch_started(logs, appender:)
        logs.each { |log| note_attempt_started(log, appender: appender, mode: :batch) }
      end

      def note_batch_confirmed(logs, appender:)
        logs.each { |log| note_attempt_confirmed(log, appender: appender, mode: :batch) }
      end

      def note_batch_failed(logs, appender:, exception:)
        logs.each { |log| note_attempt_failed(log, appender: appender, exception: exception, mode: :batch) }
      end

      private

      def record_attempt(log, appender, mode)
        return unless @enabled
        return unless log.is_a?(SemanticLogger::Log)

        identity = identity_for(appender)
        @monitor.synchronize do
          receipt = receipt_or_create_locked(log.forensic_id, identity, mode)
          at, mono = now_pair
          attempt = receipt.start_attempt(at: at, monotonic: mono)
          append_event_locked(:attempt_started, log.forensic_id, at, mono,
                              layer: write_layer(appender, mode), identity: identity,
                              attempt: attempt.number, detail: {mode: mode})
        end
      end

      def write_layer(appender, mode)
        return :inline_write if mode == :inline

        appender.is_a?(SemanticLogger::Appenders) ? :pipeline_worker : :destination_worker
      end

      def monotonic_now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      def now_pair = [Time.now, monotonic_now]

      # Stable identity of the actual destination an evidence record is about. When the registered
      # entry is an `Appender::Async` proxy, the evidence belongs to the wrapped appender that its
      # worker thread writes to; both layers then key the same receipt.
      def identity_for(appender)
        entry = appender
        destination =
          if appender.is_a?(SemanticLogger::Appender::Async)
            appender.appender
          else
            appender
          end

        name =
          begin
            named = destination.respond_to?(:name) ? destination.name : nil
            if named.nil? || named.to_s.empty?
              destination.class.name
            else
              named.to_s
            end
          rescue StandardError
            destination.class.name
          end

        {key: destination.__id__, object: destination, name: name,
         class_name: destination.class.name, proxy: !entry.equal?(destination)}
      end

      def resolve_appender_key(appender)
        return appender if appender.is_a?(Integer)

        identity_for(appender)[:key] if appender
      end

      def appender_key_for(appender)
        return appender if appender.is_a?(Integer)

        if appender.is_a?(String)
          @monitor.synchronize do
            match = @receipts.values.find { |r| r.appender_name == appender || r.appender_class == appender }
            return match&.appender_key
          end
        end
        identity_for(appender)[:key]
      end

      def trace_for_locked(log)
        trace = @traces[log.forensic_id]
        unless trace
          trace = Trace.new(id: log.forensic_id, log: log)
          @traces[log.forensic_id] = trace
        end
        trace.refresh(log)
        trace
      end

      def receipt_for_locked(event_id, identity, mode:)
        key = [event_id, identity[:key]]
        @receipts[key] ||= Receipt.new(event_id: event_id, identity: identity, mode: mode)
      end

      def receipt_or_create_locked(event_id, identity, mode)
        key = [event_id, identity[:key]]
        @receipts[key] ||= Receipt.new(event_id: event_id, identity: identity, mode: mode)
      end

      def append_event_locked(kind, event_id, at, monotonic, layer:, identity: nil,
                              attempt: nil, detail: {})
        @seq += 1
        event = Event.new(
          seq: @seq, kind: kind, event_id: event_id, at: at, monotonic: monotonic,
          layer: layer, attempt: attempt, detail: detail,
          appender_key: identity ? identity[:key] : nil,
          appender_name: identity ? identity[:name] : nil,
          appender_class: identity ? identity[:class_name] : nil
        )
        @events << event
        @condition.broadcast
        event
      end

      def format_event(event)
        appender = event.appender_name ? " appender=#{event.appender_name}" : ""
        attempt  = event.attempt ? " attempt=#{event.attempt}" : ""
        detail   = event.detail.empty? ? "" : " detail=#{Utils.safe_inspect(event.detail)}"
        "#{format_time(event.at)} [#{event.kind}] event_id=#{event.event_id}" \
          "#{appender}#{attempt} layer=#{event.layer}#{detail}"
      end

      def format_receipt(receipt)
        attempts = receipt.attempts.map do |attempt|
          "##{attempt.number}=#{attempt.outcome}" \
            "#{attempt.error_class ? "(#{attempt.error_class})" : ""}"
        end.join(", ")
        "#{receipt.status.to_s.ljust(12)} event_id=#{receipt.event_id} " \
          "appender=#{receipt.appender_name}[#{receipt.appender_class}] " \
          "attempts: #{attempts.empty? ? "none" : attempts}"
      end

      def format_time(time)
        time.strftime("%Y-%m-%d %H:%M:%S.%L %z")
      rescue StandardError
        time.to_s
      end
    end

    @default_ledger = nil
    @ledger_lock   = Mutex.new
    @enabled       = false

    # The process-wide ledger.
    def self.ledger
      @ledger_lock.synchronize { @default_ledger ||= Ledger.new }
    end

    # Enable recording on the process-wide ledger.
    def self.enable!
      @enabled = true
      ledger.enable!
      true
    end

    def self.enable = enable!

    # Disable recording without discarding the evidence already collected.
    def self.disable!
      @enabled = false
      ledger.disable!
      false
    end

    def self.disable = disable!

    def self.enabled? = @enabled == true

    # Clear all recorded evidence. Recording stays enabled.
    def self.reset! = ledger.reset!

    # Query shortcuts over the default ledger.
    def self.records = ledger.records
    def self.events  = ledger.events
    def self.traces  = ledger.traces
    def self.receipts = ledger.receipts
    def self.trace(event_id) = ledger.trace(event_id)
    def self.receipt(event_id, appender) = ledger.receipt(event_id, appender)
    def self.receipts_for(event_id) = ledger.receipts_for(event_id)
    def self.timeline(**kwargs) = ledger.timeline(**kwargs)
    def self.by_message(message) = ledger.by_message(message)
    def self.wait_for(timeout: 5, &) = ledger.wait_for(timeout: timeout, &)
    def self.report = ledger.report

    # Pipeline hooks. Each is a no-op while recording is disabled and never raises into the
    # logging path.
    def self.note_generated(log)
      return unless @enabled
      ledger.note_generated(log)
    rescue StandardError
      nil
    end

    def self.note_enqueued(log, appender:, layer: nil, queue_size: nil)
      return unless @enabled
      ledger.note_enqueued(log, appender: appender, layer: layer, queue_size: queue_size)
    rescue StandardError
      nil
    end

    def self.note_routed(log, entry:)
      return unless @enabled
      ledger.note_routed(log, entry: entry)
    rescue StandardError
      nil
    end

    def self.note_attempt_started(log, appender:, mode:)
      return unless @enabled
      ledger.note_attempt_started(log, appender: appender, mode: mode)
    rescue StandardError
      nil
    end

    def self.note_attempt_confirmed(log, appender:, mode:)
      return unless @enabled
      ledger.note_attempt_confirmed(log, appender: appender, mode: mode)
    rescue StandardError
      nil
    end

    def self.note_attempt_failed(log, appender:, exception:, mode:)
      return unless @enabled
      ledger.note_attempt_failed(log, appender: appender, exception: exception, mode: mode)
    rescue StandardError
      nil
    end

    def self.note_discarded(log, appender:, exception: nil, reason: nil)
      return unless @enabled
      ledger.note_discarded(log, appender: appender, exception: exception, reason: reason)
    rescue StandardError
      nil
    end

    def self.note_batch_started(logs, appender:)
      return unless @enabled
      ledger.note_batch_started(logs, appender: appender)
    rescue StandardError
      nil
    end

    def self.note_batch_confirmed(logs, appender:)
      return unless @enabled
      ledger.note_batch_confirmed(logs, appender: appender)
    rescue StandardError
      nil
    end

    def self.note_batch_failed(logs, appender:, exception:)
      return unless @enabled
      ledger.note_batch_failed(logs, appender: appender, exception: exception)
    rescue StandardError
      nil
    end
  end
end
