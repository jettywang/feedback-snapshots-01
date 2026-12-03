# frozen_string_literal: true

# Offline fault-drill boot shim.
#
# The drill drives the REAL repository metric code
# (lib/sidekiq/metrics/tracking.rb, lib/sidekiq/metrics/query.rb,
#  lib/sidekiq/metrics/shared.rb and lib/sidekiq/component.rb). Those files do
# `require "sidekiq"`, which would boot the whole Sidekiq gem and pull in the
# `redis-client` gem (not installed in the offline drill environment) and a
# real Redis. This shim only supplies the tiny `Sidekiq` namespace plus the
# `configure_server` lifecycle seam that tracking.rb touches at load time.
#
# No metric logic is reimplemented here: the middleware, flush and query all
# run the actual source files from lib/sidekiq. The Redis protocol seam is
# replaced by MetricsDrill::RecordingRedis.

require "logger"

module Sidekiq
  # The real sidekiq/version.rb may already have been loaded by a failed
  # `require "sidekiq"` attempt in the offline fallback; keep the real version
  # in that case instead of emitting a constant-redefinition warning.
  VERSION = "drill-shim" unless defined?(Sidekiq::VERSION)

  module JobRetry
    # tracking.rb rescues JobRetry::Skip around track_time; the drill does not
    # exercise that path but the constant must resolve if raised.
    class Skip < StandardError; end
  end

  # Minimal stand-in for Sidekiq::Config's middleware/hook registration surface.
  class DrillLifecycleConfig
    def initialize
      @middleware_registrations = []
      @hooks = Hash.new { |hash, event| hash[event] = [] }
    end

    attr_reader :middleware_registrations, :hooks

    def server_middleware
      chain = DrillMiddlewareChain.new
      yield chain
      @middleware_registrations << chain.entries
    end

    def on(event, &block)
      @hooks[event] << block
    end

    def logger
      @logger ||= Logger.new(File::NULL)
    end
  end

  class DrillMiddlewareChain
    def initialize
      @entries = []
    end

    attr_reader :entries

    def add(klass, *args)
      @entries << [klass, args]
    end
  end

  class << self
    def configure_server
      yield(@server_config ||= DrillLifecycleConfig.new)
    end

    def configure_client
      yield(@client_config ||= DrillLifecycleConfig.new) if block_given?
    end

    def default_configuration
      @server_config ||= DrillLifecycleConfig.new
    end
  end
end
