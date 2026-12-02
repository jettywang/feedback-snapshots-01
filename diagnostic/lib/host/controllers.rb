# frozen_string_literal: true

require "securerandom"
require_relative "../diag/trace"

module Host
  class DeliberateFailure < StandardError; end

  # Normal request endpoint: writes request-scoped state into RequestStore.
  class DiagController < ActionController::Base
    def ok
      marker = "normal-#{SecureRandom.hex(3)}"
      RequestStore[:diag_marker] = marker
      RequestStore[:diag_kind] = "normal"
      Diag::TRACE.event(
        layer: "host.diag_controller", point: :write_marker, action: "ok",
        marker: marker, rs_active: RequestStore.active?
      )
      render plain: [
        "DIAG normal request handled by Host::DiagController#ok",
        "marker=#{marker}",
        "request_store_active=#{RequestStore.active?}",
        "store_keys=#{RequestStore.store.keys.sort.inspect}"
      ].join("\n")
    end

    # Failure endpoint: writes the marker first, then raises. The exception is
    # handled by the host error page (config.exceptions_app = routes -> /500).
    def fail
      marker = "failure-#{SecureRandom.hex(3)}"
      RequestStore[:diag_marker] = marker
      RequestStore[:diag_kind] = "failure"
      Diag::TRACE.event(
        layer: "host.diag_controller", point: :write_marker, action: "fail",
        marker: marker, rs_active: RequestStore.active?
      )
      raise DeliberateFailure, "diagnostic deliberate failure from DiagController#fail (marker=#{marker})"
    end
  end

  # The host error page. It is reached through ActionDispatch::ShowExceptions
  # rewriting PATH_INFO to /500 and dispatching the configured exceptions_app
  # (the host routes). What it can read from RequestStore is the key evidence.
  class ErrorsController < ActionController::Base
    def internal_error
      exception = request.env["action_dispatch.exception"]
      marker = RequestStore[:diag_marker]
      active = RequestStore.active?
      original_path = request.env["action_dispatch.original_path"]

      Diag::TRACE.event(
        layer: "host.errors_controller", point: :error_page_read,
        marker: marker, active: active,
        exception_class: exception&.class&.name,
        exception_message: exception&.message,
        original_path: original_path
      )

      render status: 500, plain: [
        "HOST ERROR PAGE handled by Host::ErrorsController#internal_error",
        "status=500",
        "exception=#{exception&.class&.name}: #{exception&.message}",
        "original_path=#{original_path}",
        "request_store_active=#{active}",
        "request_store[:diag_marker]=#{marker.inspect}",
        "request_store_source=#{defined?(RequestStore) ? RequestStore::VERSION : "unknown"}"
      ].join("\n")
    end
  end
end
