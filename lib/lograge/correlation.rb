# frozen_string_literal: true

require 'securerandom'
require 'request_store'
require 'lograge/correlation/log_sink'

module Lograge
  # Optional forensic correlation. When enabled, Lograge records evidence for
  # the Active Support notifications that feed a single request's log line and
  # ties them together with a per-processing correlation id.
  #
  # The evidence deliberately stores only the event category and its source
  # (the two parts of the notification name), never payload contents. A
  # notification observed outside of any tracked processing is emitted as
  # *unconfirmed* instead of being attached to a request it cannot be proven to
  # belong to.
  module Correlation
    CONTEXT_KEY = :lograge_correlation_context
    BOUNDARY_KEY = :lograge_correlation_active

    # Notifications that mark the beginning of a tracked processing. Anything
    # observed before one of these on the same thread stays unconfirmed.
    DEFAULT_BOUNDARY_EVENTS = %w[
      start_processing.action_controller
      perform_action.action_cable
      subscribe.action_cable
      unsubscribe.action_cable
      connect.action_cable
      disconnect.action_cable
    ].freeze

    # Notifications that mark the end of a tracked processing. The context is
    # flushed and closed when one of these is recorded.
    DEFAULT_TERMINAL_EVENTS = %w[
      process_action.action_controller
      perform_action.action_cable
      subscribe.action_cable
      unsubscribe.action_cable
      connect.action_cable
      disconnect.action_cable
    ].freeze

    mattr_accessor :enabled, :watched_events, :boundary_events, :terminal_events,
                   :sink, :id_generator, :subscriber

    def self.configure(config)
      config = symbolize_config(config)
      self.enabled = config[:enabled] == true
      self.watched_events = config[:watched_events] || //
      self.boundary_events = Array(config[:boundary_events] || DEFAULT_BOUNDARY_EVENTS)
      self.terminal_events = Array(config[:terminal_events] || DEFAULT_TERMINAL_EVENTS)
      self.sink = config[:sink] || Lograge::Correlation::LogSink.new
      self.id_generator = config[:id_generator] || -> { SecureRandom.uuid }
      setup_subscription if enabled
    end

    def self.symbolize_config(config)
      case config
      when Hash then config.transform_keys(&:to_sym)
      else
        keys = %i[enabled watched_events boundary_events terminal_events sink id_generator]
        keys.each_with_object({}) do |key, hash|
          hash[key] = config.public_send(key) if config.respond_to?(key)
        end
      end
    end
    private_class_method :symbolize_config

    def self.reset!
      ActiveSupport::Notifications.unsubscribe(subscriber) if subscriber
      self.subscriber = nil
      self.enabled = false
      self.sink = nil
      self.id_generator = nil
      self.watched_events = nil
      self.boundary_events = nil
      self.terminal_events = nil
      RequestStore.delete(CONTEXT_KEY)
      RequestStore.delete(BOUNDARY_KEY)
    end

    def self.enabled?
      enabled == true
    end

    # Entry point used by the log subscribers for their terminal event. It
    # opens the boundary defensively (in case no boundary event fired), records
    # the event itself, returns the correlation id, then flushes and closes.
    def self.record(event)
      return nil unless enabled?

      open_boundary(reset: false)
      current = ensure_context
      current.add(evidence(event.name, current), name: event.name)
      current.mark_terminal!
      id = current.id
      finalize!
      id
    end

    # Discard an open context without flushing, e.g. when the event is ignored.
    def self.discard!
      return unless enabled?

      RequestStore.delete(CONTEXT_KEY)
      RequestStore.delete(BOUNDARY_KEY)
    end

    # Add the correlation id to the compact log data without changing any of
    # the existing fields.
    def self.annotate(data, _event)
      return data unless enabled?

      open_boundary(reset: false)
      data.merge(correlation_id: ensure_context.id)
    end

    def self.setup_subscription
      return if subscriber

      self.subscriber = ActiveSupport::Notifications.subscribe(watched_events, Listener.new)
    end

    # Called by the listener at the start of an instrumented block, before any
    # nested notification can fan out. A boundary event opens the request scope
    # and is recorded immediately, so every notification nested inside it is
    # confirmed as belonging to the same processing.
    def self.start(name)
      return unless enabled?

      return unless boundary_event?(name)

      open_boundary(reset: true)
      current = ensure_context
      current.add(evidence(name, current), name: name)
    end

    # Called by the listener when an instrumented block finishes.
    def self.finish(name)
      return unless enabled?

      # Boundary events were already recorded when they started.
      return if boundary_event?(name)

      if request_active?
        current = ensure_context
        current.add(evidence(name, current), name: name)
        current.mark_terminal! if terminal_event?(name)
        finalize! if current.terminal?
      else
        emit_unconfirmed(name)
      end
    end

    def self.open_boundary(reset: false)
      # A fresh boundary starts a fresh context, but an already-open boundary
      # must keep the evidence collected so far. Only the listener's boundary
      # event passes +reset+; the defensive calls from #record/#annotate do not.
      if reset || !request_active?
        RequestStore.delete(CONTEXT_KEY)
        RequestStore.store[BOUNDARY_KEY] = true
      end
    end
    private_class_method :open_boundary

    def self.finalize!
      current = context
      return unless current

      current.evidence.each { |record| sink.call(record) }
      RequestStore.delete(CONTEXT_KEY)
      RequestStore.delete(BOUNDARY_KEY)
    end
    private_class_method :finalize!

    def self.ensure_context
      RequestStore.store[CONTEXT_KEY] ||= Context.new(id_generator.call)
    end
    private_class_method :ensure_context

    def self.context
      RequestStore.store[CONTEXT_KEY]
    end
    private_class_method :context

    def self.request_active?
      RequestStore.store[BOUNDARY_KEY] == true
    end
    private_class_method :request_active?

    def self.emit_unconfirmed(name)
      category, source = split_name(name)
      sink.call(
        correlation_id: nil,
        confirmed: false,
        sequence: nil,
        category: category,
        source: source
      )
    end
    private_class_method :emit_unconfirmed

    def self.evidence(name, current)
      category, source = split_name(name)
      {
        correlation_id: current.id,
        confirmed: true,
        sequence: current.next_sequence,
        category: category,
        source: source
      }
    end
    private_class_method :evidence

    # "process_action.action_controller" -> ["process_action",
    # "action_controller"]. A name without a source cannot be attributed.
    def self.split_name(name)
      category, separator, source = name.to_s.partition('.')
      [category, separator.empty? ? 'unknown' : source]
    end
    private_class_method :split_name

    def self.boundary_event?(name)
      matches?(boundary_events, name)
    end
    private_class_method :boundary_event?

    def self.terminal_event?(name)
      matches?(terminal_events, name)
    end
    private_class_method :terminal_event?

    def self.matches?(patterns, name)
      patterns.any? do |pattern|
        pattern.is_a?(Regexp) ? pattern.match?(name) : pattern == name
      end
    end
    private_class_method :matches?

    # Evented notification listener. Responding to #start and #finish makes
    # Active Support wrap it in an EventedGroup, so #start runs before the
    # instrumented block and #finish after it (block subscribers only ever see
    # the finish and cannot open a boundary in time).
    class Listener
      def start(name, _id, _payload)
        Correlation.start(name)
      end

      def finish(name, _id, _payload)
        Correlation.finish(name)
      end
    end

    # Per-processing state. Stored in RequestStore so it is scoped to the
    # request's thread/fiber and cannot leak between concurrent processings.
    class Context
      attr_reader :id, :evidence

      def initialize(id)
        @id = id
        @evidence = []
        @sequence = 0
        @recorded_names = []
        @terminal = false
      end

      def terminal?
        @terminal
      end

      def mark_terminal!
        @terminal = true
      end

      # The same notification can reach us twice: through the generic
      # listener and through the log subscriber's own handler, and an Action
      # Cable event such as +connect+ is both a boundary and a terminal event.
      # Deduplicate by notification name so each one contributes one record.
      def add(record_data, name:)
        return if @recorded_names.include?(name)

        @recorded_names << name
        @evidence << record_data
      end

      def next_sequence
        @sequence += 1
      end
    end
  end
end
