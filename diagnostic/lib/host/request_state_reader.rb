# frozen_string_literal: true

require_relative "../diag/trace"

module Host
  # A genuine host custom middleware (a business-stack member, NOT a probe).
  # It is registered at one fixed layer in every scenario - immediately before
  # ActionDispatch::ShowExceptions - so the diagnostic can answer
  # "at which layer can a custom middleware read current request state?".
  #
  # Its observations are reported through Diag::TRACE, but its call path and
  # return values behave exactly like an ordinary middleware.
  class RequestStateReader
    LAYER = "host.custom_request_state_reader"

    def initialize(app)
      @app = app
    end

    def call(env)
      path = env["PATH_INFO"]
      Diag::TRACE.event(
        layer: LAYER, point: :enter, path: path,
        rs_active: RequestStore.active?,
        marker: Thread.current[:request_store]&.[](:diag_marker)
      )

      begin
        response = @app.call(env)
        Diag::TRACE.event(
          layer: LAYER, point: :exit, path: path, status: response[0],
          rs_active: RequestStore.active?,
          marker: Thread.current[:request_store]&.[](:diag_marker)
        )
        response
      rescue Exception => error
        Diag::TRACE.event(
          layer: LAYER, point: :raise, path: path,
          error_class: error.class.name,
          rs_active: RequestStore.active?,
          marker: Thread.current[:request_store]&.[](:diag_marker)
        )
        raise
      end
    end
  end
end
