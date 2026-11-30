# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path(__dir__))
require 'application'
require 'sink'

module Demo
  class Boot
    attr_reader :app, :coordinator, :native_sink, :lograge_sink, :admin_sink

    # A Rails application is a process-wide singleton: its middleware proxy and
    # initializers can only be applied once. Boot exactly one harness and reuse
    # it across examples instead of re-initializing per test.
    @instance = nil
    @instance_mutex = Mutex.new

    def self.instance
      @instance_mutex.synchronize { @instance ||= new }
    end

    def initialize
      @native_sink = Sink.new('rails-native')
      @lograge_sink = Sink.new('lograge')
      # Configuration publish/revert lifecycle messages go here, never into the
      # request-scoped native channel, so request-log assertions stay exact.
      @admin_sink = Sink.new('log-runtime-admin')

      rails_logger = @native_sink.logger
      # Route Rails' own logger through the per-request suppression gate.
      gated = LogRuntime::NativeLogGate.new(rails_logger)

      # Build the coordinator before initialize so its manager can be handed to
      # the snapshot-pinning middleware in the stack.
      @coordinator = LogRuntime::Coordinator.new(
        rails_app: Demo::Application,
        rails_logger: gated,
        lograge_logger: @lograge_sink.logger,
        admin_logger: @admin_sink.logger
      )

      # Replace the stock Rack logger first so the "Started" line honours lean
      # mode, then pin the snapshot immediately before it. RequestStore already
      # wraps the whole request via its own railtie.
      Demo::Application.config.middleware.swap(
        Rails::Rack::Logger, LogRuntime::GatingRackLogger, Demo::Application.config.log_tags
      )
      Demo::Application.config.middleware.insert_before(
        LogRuntime::GatingRackLogger, LogRuntime::Middleware, @coordinator.manager
      )
      Demo::Application.config.logger = rails_logger

      Demo::Application.initialize!
      @app = Demo::Application.app

      # Swap the live Rails logger for the gating wrapper after boot.
      Rails.logger = gated
      ActiveSupport::LogSubscriber.logger = gated
      LogRuntime.rails_logger = gated
      Lograge.logger = @lograge_sink.logger
      @app
    end

    def manager
      coordinator.manager
    end

    def current
      coordinator.current
    end
  end
end
