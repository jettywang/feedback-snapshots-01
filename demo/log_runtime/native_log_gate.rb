# frozen_string_literal: true

require 'delegate'
require 'log_runtime/middleware'

module LogRuntime
  # Wraps the real Rails logger and decides, per pinned request snapshot,
  # whether the framework's own log lines may be written.
  #
  #   native / dual -> native lines pass through unchanged
  #   lean          -> native lines are swallowed (only Lograge remains)
  #
  # Outside of a request (snapshot nil) the gate is transparent so background
  # and boot logging are never lost.
  class NativeLogGate < SimpleDelegator
    %i[debug info warn error fatal unknown].each do |severity|
      define_method(severity) do |*args, &block|
        __getobj__.send(severity, *args, &block) unless suppress?
      end
    end

    def suppress?
      snapshot = Middleware.current_snapshot
      snapshot ? snapshot.native_suppressed? : false
    end
  end
end
