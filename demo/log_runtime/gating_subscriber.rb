# frozen_string_literal: true

require 'lograge/log_subscribers/action_controller'
require 'log_runtime/middleware'

module LogRuntime
  # A Lograge ActionController subscriber that only emits when the snapshot
  # pinned for the current request asks for Lograge output.
  #
  # The decision reads the request-pinned snapshot, so a long-running request
  # keeps emitting (or not) according to the configuration active when it
  # entered, regardless of later publishes. The formatter is taken from the
  # snapshot rather than global Lograge state, keeping concurrent generations
  # fully isolated.
  class GatingSubscriber < Lograge::LogSubscribers::ActionController
    class << self
      # A fresh subclass per published configuration keeps Lograge's class-level
      # notification pattern bookkeeping independent across generations.
      #
      # ActiveSupport::Subscriber only wires events for methods defined directly
      # on the attaching class (it ignores inherited methods), so the event
      # handlers are re-declared on each generated subclass.
      def build
        parent = self
        Class.new(self) do
          define_method(:process_action) do |event|
            # Resolve to the parent implementation at call time so the gating
            # logic below stays in one place.
            parent.instance_method(:process_action).bind(self).call(event)
          end

          define_method(:redirect_to) do |event|
            parent.instance_method(:redirect_to).bind(self).call(event)
          end

          define_method(:unpermitted_parameters) do |event|
            parent.instance_method(:unpermitted_parameters).bind(self).call(event)
          end
        end
      end
    end

    def logger
      snapshot = Middleware.current_snapshot
      snapshot&.lograge_logger || Lograge.logger || super
    end

    private

    def process_main_event(event)
      snapshot = Middleware.current_snapshot
      return if snapshot.nil? || !snapshot.lograge?

      return if Lograge.ignore?(event)

      payload = event.payload
      data = extract_request(event, payload)
      data = before_format(data, payload)
      formatted_message = snapshot.formatter.call(data)
      logger.send(Lograge.log_level, formatted_message)
    end
  end
end
