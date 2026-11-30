# frozen_string_literal: true

require 'rails/rack/logger'
require 'log_runtime/middleware'

module LogRuntime
  # Replaces Rails::Rack::Logger's request bookkeeping so the "Started GET ..."
  # line honours the snapshot pinned for the current request.
  #
  # In lean mode the start line (and the framework request instrumentation that
  # drives ActionController/ActionView subscribers) is suppressed, leaving only
  # the Lograge entry. In native/dual mode the stock Rails behaviour is kept.
  # The request.action_dispatch instrumentation handle is always finished so
  # instrumentation nesting stays balanced.
  class GatingRackLogger < Rails::Rack::Logger
    private

    def call_app(request, env)
      snapshot = Middleware.current_snapshot
      instrumenter = ActiveSupport::Notifications.instrumenter
      handle = instrumenter.build_handle('request.action_dispatch', request: request)
      handle.start

      logger_tag_pop_count = env['rails.rack_logger_tag_count']

      logger.info { started_request_message(request) } unless snapshot&.native_suppressed?

      status, headers, body = response = @app.call(env)
      body = ::Rack::BodyProxy.new(body) { finish(handle, logger_tag_pop_count) }
      response.frozen? ? [status, headers, body] : response.tap { |r| r[2] = body }
    rescue Exception
      finish(handle, logger_tag_pop_count)
      raise
    end

    def finish(handle, logger_tag_pop_count)
      handle.finish
      logger.pop_tags(logger_tag_pop_count) if logger.respond_to?(:pop_tags) && logger_tag_pop_count.to_i.positive?
      ActiveSupport::LogSubscriber.flush_all!
    end

    def logger
      LogRuntime.rails_logger || super
    end
  end
end
