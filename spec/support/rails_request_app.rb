# frozen_string_literal: true

require 'delegate'
require 'logger'
require 'rails'
require 'action_controller/railtie'
require 'lograge/railtie'
require 'rack/mock'

module Lograge
  module Specs
    # A request-scoped logger that records the entries Rails actually writes,
    # rather than mocking a logger interface.
    class RecordingLogger
      attr_reader :entries
      attr_accessor :level, :formatter

      def initialize(label)
        @label = label
        @entries = []
        @level = Logger::DEBUG
        @formatter = nil
      end

      %i[debug info warn error fatal unknown].each do |level|
        define_method(level) do |message = nil, &block|
          message = block.call if message.nil? && block
          @entries << { level: level, label: @label, message: message.to_s }
          message
        end
      end

      def flush; end
      def close; end
      def pop_tags(_count); end
      def push_tags(*_tags); [] end

      def debug? = true
      def info? = true
      def warn? = true
      def error? = true
      def fatal? = true

      def messages
        @entries.map { |entry| entry[:message] }
      end

      def clear
        @entries.clear
      end
    end

    class ProbeController < ActionController::Base
      class << self
        attr_accessor :internal_logger
      end

      def ok
        render plain: 'ok'
      end

      def audit
        self.class.internal_logger.info('security audit approved')
        render plain: 'audited'
      end

      def boom
        raise 'probe failure'
      end

      def redirect
        redirect_to '/ok'
      end
    end

    # Stops a request after Rails::Rack::Logger has logged its request line but
    # before Action Controller dispatches, modelling an upstream early return.
    class UpstreamShortCircuit
      def initialize(app)
        @app = app
      end

      def call(env)
        return [418, { 'content-type' => 'text/plain' }, ['teapot']] if env['PATH_INFO'] == '/short'

        @app.call(env)
      end
    end

    class RequestApp < Rails::Application
      config.eager_load = false
      config.secret_key_base = 'spec-secret-key-base' * 4
      config.log_level = :debug
      config.action_dispatch.show_exceptions = :all
      config.consider_all_requests_local = false
      config.active_support.deprecation = :silence
    end

    # Boots one isolated Rails application for one scenario. Rails mutates
    # process-global state (autoload paths and notification subscribers) during
    # boot, so each scenario runs in a fresh Ruby process rather than trying to
    # un-boot a previous application.
    class AppHarness
      HOST = 'www.example.test'

      attr_reader :app, :public_logger, :action_logger, :notifications

      def self.run(scenario)
        new(SCENARIOS.fetch(scenario.to_sym))
      end

      SCENARIOS = {
        lograge: { lograge_enabled: true },
        lograge_with_original_log: { lograge_enabled: true, keep_original_rails_log: true },
        lograge_silenced_public: { lograge_enabled: true, keep_original_rails_log: true,
                                   silence_public_logger: true },
        lograge_wrong_silent_target: { lograge_enabled: true, keep_original_rails_log: true,
                                       silence_action_logger: true },
        no_lograge: { lograge_enabled: false }
      }.freeze

      def initialize(options = {})
        lograge_enabled = options.fetch(:lograge_enabled, true)
        keep_original_rails_log = options.fetch(:keep_original_rails_log, false)
        silence_public_logger = options.fetch(:silence_public_logger, false)
        silence_action_logger = options.fetch(:silence_action_logger, false)

        @public_logger = RecordingLogger.new('public')
        configured_logger = silence_public_logger ? Lograge::SilentLogger.new(@public_logger) : @public_logger
        action_logger = RecordingLogger.new('action')
        @action_logger = silence_action_logger ? Lograge::SilentLogger.new(action_logger) : action_logger
        ProbeController.internal_logger = action_logger
        @notifications = []

        application_class = Class.new(RequestApp)
        application_class.config.logger = configured_logger
        application_class.config.lograge.enabled = lograge_enabled
        application_class.config.lograge.logger = @action_logger
        application_class.config.lograge.formatter = Lograge::Formatters::KeyValue.new
        application_class.config.lograge.keep_original_rails_log = keep_original_rails_log
        application_class.config.middleware.insert_after Rails::Rack::Logger, UpstreamShortCircuit
        application_class.initialize!

        draw_routes(application_class)
        @app = application_class.instance
      end

      def request(path)
        @notifications.clear
        @public_logger.clear
        @action_logger.clear if @action_logger.respond_to?(:clear)

        subscription = ActiveSupport::Notifications.subscribe(/\A.*\.action_controller\z/) do |*args|
          @notifications << { name: args[0], payload: args.last.dup }
        end

        status, _headers, body = @app.call(Rack::MockRequest.env_for(path, 'HTTP_HOST' => HOST))
        body.each {}
        body.close if body.respond_to?(:close)
        status
      ensure
        ActiveSupport::Notifications.unsubscribe(subscription) if subscription
      end

      def public_messages
        @public_logger.messages
      end

      def action_messages
        @action_logger.messages
      end

      def notification_names
        @notifications.map { |entry| entry[:name] }
      end

      def notification_payloads
        @notifications.map { |entry| entry[:payload] }
      end

      private

      def draw_routes(application_class)
        application_class.routes.draw do
          get '/ok' => Lograge::Specs::ProbeController.action(:ok)
          get '/audit' => Lograge::Specs::ProbeController.action(:audit)
          get '/boom' => Lograge::Specs::ProbeController.action(:boom)
          get '/redirect' => Lograge::Specs::ProbeController.action(:redirect)
        end
      end
    end
  end
end
