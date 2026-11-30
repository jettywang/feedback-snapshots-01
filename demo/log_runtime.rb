# frozen_string_literal: true

require 'lograge'
require 'log_runtime/snapshot'
require 'log_runtime/native_log_gate'
require 'log_runtime/middleware'
require 'log_runtime/gating_rack_logger'
require 'log_runtime/gating_subscriber'
require 'log_runtime/native_baseline'
require 'log_runtime/manager'
require 'log_runtime/coordinator'

module LogRuntime
  class << self
    # The gated Rails logger the Rack logger and framework subscribers write
    # through. Set once during boot.
    attr_accessor :rails_logger
  end
end
