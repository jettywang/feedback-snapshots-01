# frozen_string_literal: true

require "logger"
require "json"
require "rack/test"
require "action_dispatch"
require "action_controller"

require_relative "trace"
require_relative "instrument"
require_relative "register"
require_relative "scenarios"
require_relative "../host/diagnostic_app"
require_relative "../host/request_state_reader"
require_relative "../host/controllers"

module Diag
  # Boots one scenario as a real Rails application, audits the constructed Rack
  # stack with the Trace ledger, serves exactly one normal and one failing
  # request through Rack::Test, and returns a JSON-serializable evidence hash.
  class Runner
    REPO_ROOT = File.expand_path("../../..", __dir__)
    DIAG_ROOT = File.expand_path("../..", __dir__)

    def self.run(scenario)
      new(scenario).run
    end

    def initialize(scenario)
      @scenario = scenario
      @trace = Diag::TRACE
    end

    def run
      app = Host::DiagnosticApp.new
      Rails.application = app if Rails.respond_to?(:application=)
      configure_app(app)

      # Routes live in diagnostic/config/routes.rb and are loaded by Rails' own
      # RoutesReloader during initialize!. The host error page is wired to the
      # same route set before the Finisher's :build_middleware_stack builds the
      # Rack stack (which captures config.exceptions_app).
      app.config.exceptions_app = app.routes

      register_common_host_middleware(app)
      register_scenario_request_store(app, :boot)
      # Scheme 3 models the post-reload registration state: the reload-stage
      # host re-registration is part of the stack plan before construction.
      register_scenario_request_store(app, :reload) if @scenario[:reload_cycle]

      app.initialize! # runs the real RequestStore Railtie initializer; Finisher builds the stack

      reload_phase!(app) if @scenario[:reload_cycle]

      built_stack = app.app # memoized stack already built by the Finisher initializer
      stack_entries = @trace.assign_sources!(app.config.middleware)
      @trace.stack_entries = stack_entries

      railtie_check = collect_railtie_check

      # Serve through the Application itself: Rails::Application#call merges
      # env_config (action_dispatch.show_exceptions / show_detailed_exceptions /
      # logger / ...) exactly like a real Rack server (`run Rails.application`),
      # then delegates to the same built stack audited above.
      requests = execute_requests(app)
      @trace.attach_runtime_sources!(stack_entries)

      checks = evaluate_checks(stack_entries, requests, railtie_check)

      {
        schema: "request-store-deployment-diagnostic/v1",
        scenario_id: @scenario[:id],
        scenario_title: @scenario[:title],
        scenario_startup: @scenario[:startup],
        generated_at: Time.now.utc.iso8601,
        rerun_command: "diagnostic/run.sh #{@scenario[:id]}",
        environment: environment_info(app),
        railtie_insertion: railtie_check,
        registration_ledger: @trace.registrations.map { |rec| sanitize_registration(rec) },
        final_stack: stack_entries.map { |entry| sanitize_entry(entry) },
        requests: requests.map { |req| sanitize_request(req) },
        lifecycle: @trace.lifecycle,
        reload: @reload_evidence || { performed: false },
        checks: checks
      }
    rescue Exception => error
      {
        schema: "request-store-deployment-diagnostic/v1",
        scenario_id: @scenario.nil? ? "unknown" : @scenario[:id],
        fatal_error: "#{error.class}: #{error.message}",
        backtrace: error.backtrace&.first(25),
        generated_at: Time.now.utc.iso8601
      }
    end

    private

    def configure_app(app)
      app.config.instance_variable_set(:@root, DIAG_ROOT)
      app.config.consider_all_requests_local = false
      app.config.hosts = []
      app.config.secret_key_base = "request-store-diag-secret-base-0123456789abcdef"
      app.config.eager_load = false
      app.config.cache_classes = !@scenario[:reloading_enabled]
      app.config.enable_reloading = @scenario[:reloading_enabled]
      app.config.log_level = :error
      null_logger = Logger.new(File::NULL)
      app.config.logger = null_logger
      Rails.logger = null_logger if Rails.respond_to?(:logger=)
      # Deterministic, quiet boot: no file logs, no asset pipeline, no DB.
      app.config.public_file_server.enabled = false
    end

    def register_common_host_middleware(app)
      # The custom layer whose readability the diagnosis questions. Fixed anchor
      # in every scheme: immediately outside ActionDispatch::ShowExceptions.
      Diag::Register.insert_before(
        app, ActionDispatch::ShowExceptions, Host::RequestStateReader,
        stage: "host_boot", generation: 1, label: "host-custom-state-reader"
      )
    end

    def register_scenario_request_store(app, phase)
      case @scenario[:id]
      when "auto"
        # Host deliberately registers nothing: the Railtie is the sole owner.
        nil
      when "host_adjust"
        Diag::Register.use(
          app, RequestStore::Middleware,
          stage: "host_boot", generation: 1, label: "host-explicit-request-store-tail"
        )
      when "reload_duplicate"
        if phase == :boot
          Diag::Register.use(
            app, RequestStore::Middleware,
            stage: "host_boot", generation: 1, label: "host-explicit-request-store-tail"
          )
        else
          Diag::Register.use(
            app, RequestStore::Middleware,
            stage: "host_reload", generation: 2, label: "host-explicit-request-store-after-reload"
          )
        end
      end
    end

    def reload_phase!(app)
      # Real Rails/ActiveSupport reload cycle (prepare/complete callbacks; the
      # RequestStore Railtie installed an ActiveSupport::Reloader.to_complete
      # clear hook, visible in the lifecycle trace). The reload-stage host
      # registration itself was recorded in the proxy plan before initialize!,
      # so the Finisher-built stack already contains the duplicated entry.
      clears_before = @trace.lifecycle.count { |e| e[:event] == "RequestStore.clear!" }
      app.reloader.reload!
      clears_after = @trace.lifecycle.count { |e| e[:event] == "RequestStore.clear!" }
      @reload_evidence = {
        performed: true,
        reloader_class: app.reloader.name,
        clear_callbacks_observed_during_reload: clears_after - clears_before
      }
    end

    def draw_routes!(app)
      app.routes.draw do
        get "/diag/ok", to: Host::DiagController.action(:ok)
        get "/diag/fail", to: Host::DiagController.action(:fail)
        get "/500", to: Host::ErrorsController.action(:internal_error)
      end
    end

    def collect_railtie_check
      initializer = RequestStore::Railtie.initializers.find { |init| init.name == "request_store.insert_middleware" }
      railtie_path = File.join(REPO_ROOT, "lib", "request_store", "railtie.rb")
      request_id_defined = ActionDispatch.const_defined?(:RequestId)
      {
        gem_version: RequestStore::VERSION,
        gem_lib_path: File.join(REPO_ROOT, "lib"),
        railtie_class: RequestStore::Railtie.name,
        railtie_file: railtie_path,
        initializer_name: initializer&.name,
        initializer_source_location: initializer_block_location(initializer),
        condition_request_id_defined: request_id_defined,
        condition_branch_taken: request_id_defined ? "insert_after ActionDispatch::RequestId" : "insert_after Rack::MethodOverride",
        railie_registered: Rails::Railtie.subclasses.include?(RequestStore::Railtie),
        reloader_complete_hook: ActiveSupport::Reloader.respond_to?(:to_complete)
      }
    end

    def initializer_block_location(initializer)
      block = initializer&.block
      return nil unless block.respond_to?(:source_location)
      block.source_location
    rescue StandardError
      nil
    end

    def execute_requests(rack_app)
      session = Rack::Test::Session.new(Rack::MockSession.new(rack_app, "diag.example"))
      [
        one_request(session, "normal", "/diag/ok"),
        one_request(session, "failure", "/diag/fail")
      ]
    end

    def one_request(session, label, path)
      @trace.request_label = label
      began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      response = session.get(path)
      elapsed = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - began) * 1000).round(2)
      body = response.body.to_s
      begin
        response.close if response.respond_to?(:close)
      rescue StandardError
        nil
      end
      {
        label: label,
        path: path,
        status: response.status,
        content_type: response.headers["content-type"],
        response_body: body,
        duration_ms: elapsed,
        events: @trace.events.select { |event| event[:request] == label },
        rs_calls: @trace.rs_calls.select { |call| call[:request] == label },
        lifecycle: @trace.lifecycle.select { |event| event[:request] == label }
      }
    ensure
      @trace.request_label = nil
    end

    def evaluate_checks(entries, requests, railtie_check)
      rs_entries = entries.select { |e| e[:name] == "RequestStore::Middleware" }
      rs_regs = @trace.registrations.select { |r| r[:registered_klass] == "RequestStore::Middleware" }
      railtie_rs = rs_entries.select { |e| e.dig(:source, :source) == "railtie" }
      host_rs = rs_entries.select { |e| e.dig(:source, :source) == "host" }

      failure = requests.find { |r| r[:label] == "failure" }
      error_read = failure&.dig(:events)&.find { |e| e[:layer] == "host.errors_controller" && e[:point] == :error_page_read }

      runtime_order_ok = requests.map do |req|
        positions = req[:rs_calls].sort_by { |c| c[:rs_order_within_request] }.map { |c| c[:position] }
        { request: req[:label], positions: positions, strictly_outer_to_inner: positions == positions.compact.sort }
      end

      probe_stack_members = entries.map { |e| e[:name] }.select { |name| name =~ /Diag|Instrument|Trace/ }
      intended_custom_member = entries.count { |e| e[:name] == "Host::RequestStateReader" }

      checks = [
        check("railtie_insertion_condition_matches",
              railtie_check[:condition_request_id_defined] == true &&
                railtie_check[:condition_branch_taken] == "insert_after ActionDispatch::RequestId"),
        check("railtie_entry_present_once", railtie_rs.size == 1,
              "railtie RS entries=#{railtie_rs.size}"),
        check("rs_entry_count_matches_scenario", rs_entries.size == @scenario[:expected_rs_entries],
              "entries=#{rs_entries.size} expected=#{@scenario[:expected_rs_entries]}"),
        check("host_registration_count_matches", host_rs.size == @scenario[:host_request_store_registrations],
              "host RS entries=#{host_rs.size} expected=#{@scenario[:host_request_store_registrations]}"),
        check("every_rs_call_maps_to_source",
              requests.all? { |r| r[:rs_calls].all? { |c| c[:source] && c[:position] } }),
        check("runtime_entry_order_follows_stack_positions",
              runtime_order_ok.all? { |c| c[:strictly_outer_to_inner] }),
        check("observation_probes_not_in_stack",
              probe_stack_members.empty? && intended_custom_member == 1,
              "diag-named stack members=#{probe_stack_members.inspect}; host reader count=#{intended_custom_member}"),
        check("normal_request_served_200", requests.first&.dig(:status) == 200,
              "status=#{requests.first&.dig(:status)}"),
        check("failure_request_served_by_host_error_page_500",
              failure&.dig(:status) == 500 && error_read && failure[:response_body].include?("HOST ERROR PAGE"),
              "status=#{failure&.dig(:status)} error_page=#{!error_read.nil?}"),
        check("error_page_read_matches_scenario_expectation",
              error_read && expected_error_read?(error_read),
              "marker=#{error_read&.dig(:marker).inspect} active=#{error_read&.dig(:active).inspect}")
      ]

      {
        all_passed: checks.all? { |c| c[:passed] },
        items: checks,
        runtime_rs_order: runtime_order_ok,
        error_page_read: error_read,
        rs_entry_sources: rs_entries.map { |e| { position: e[:position], source: e[:source] } }
      }
    end

    def expected_error_read?(read)
      if @scenario[:expected_error_page_marker] == "failure"
        read[:marker].is_a?(String) && read[:marker].start_with?("failure-") && read[:active] == true
      else
        read[:marker].nil? && read[:active] == false
      end
    end

    def check(id, passed, detail = nil)
      { id: id, passed: !!passed, detail: detail }
    end

    def environment_info(app)
      {
        ruby: RUBY_VERSION,
        ruby_platform: RUBY_PLATFORM,
        rails: Rails::VERSION::STRING,
        rack: Rack::RELEASE,
        request_store: RequestStore::VERSION,
        request_store_loaded_from: $LOADED_FEATURES.find { |f| f.end_with?("request_store.rb") },
        rails_loaded_from: $LOADED_FEATURES.find { |f| f.end_with?("railties.rb") || f =~ %r{railties-[\d.]+/lib/rails\.rb} },
        app_root: app.config.root.to_s,
        rails_env: Rails.env.to_s
      }
    end

    def sanitize_registration(rec)
      rec
    end

    def sanitize_entry(entry)
      entry
    end

    def sanitize_request(req)
      req
    end
  end
end
