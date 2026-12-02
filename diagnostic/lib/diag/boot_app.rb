# frozen_string_literal: true

require_relative "runner"

module Diag
  # Builds one scenario as a live Rack application for config.ru/rackup.
  # The canonical evidence collection is Diag::Runner (run_scenario.rb / run.sh).
  class BootApp
    def self.call(scenario_id)
      new(scenario_id).rack_app
    end

    def initialize(scenario_id)
      @scenario = Diag::SCENARIOS.fetch(scenario_id)
      Diag::Instrument.install_registration_tracing!
      repo_lib = File.expand_path("../../../lib", __dir__)
      $LOAD_PATH.unshift(repo_lib) unless $LOAD_PATH.include?(repo_lib)
      require "request_store"
      Diag::Instrument.install_request_store_tracing!
    end

    def rack_app
      runner = Diag::Runner.new(@scenario)
      app = Host::DiagnosticApp.new
      Rails.application = app if Rails.respond_to?(:application=)
      runner.send(:configure_app, app)
      app.config.exceptions_app = app.routes
      runner.send(:register_common_host_middleware, app)
      runner.send(:register_scenario_request_store, app, :boot)
      runner.send(:register_scenario_request_store, app, :reload) if @scenario[:reload_cycle]
      app.initialize!
      runner.send(:reload_phase!, app) if @scenario[:reload_cycle]
      app
    end
  end
end
