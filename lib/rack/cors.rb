# frozen_string_literal: true

require 'logger'
require_relative 'cors/path_selection'
require_relative 'cors/resources'
require_relative 'cors/resource'
require_relative 'cors/result'
require_relative 'cors/version'

module Rack
  class Cors
    HTTP_ORIGIN   = 'HTTP_ORIGIN'
    HTTP_X_ORIGIN = 'HTTP_X_ORIGIN'

    HTTP_ACCESS_CONTROL_REQUEST_METHOD  = 'HTTP_ACCESS_CONTROL_REQUEST_METHOD'
    HTTP_ACCESS_CONTROL_REQUEST_HEADERS = 'HTTP_ACCESS_CONTROL_REQUEST_HEADERS'

    PATH_INFO      = 'PATH_INFO'
    SCRIPT_NAME    = 'SCRIPT_NAME'
    REQUEST_METHOD = 'REQUEST_METHOD'

    RACK_LOGGER = 'rack.logger'
    RACK_CORS   =
      # retaining the old key for backwards compatibility
      ENV_KEY = 'rack.cors'

    # Key under which the request's shared path selection is exposed to other
    # middleware (for example a request guard) so that both agree on which
    # resource was actually selected.
    PATH_SELECTION_KEY = 'rack.cors.path_selection'

    OPTIONS     = 'OPTIONS'

    DEFAULT_VARY_HEADERS = ['Origin'].freeze

    def initialize(app, opts = {}, &block)
      @app = app
      @debug_mode = !!opts[:debug]
      @logger = @logger_proc = nil

      logger = opts[:logger]
      if logger
        if logger.respond_to? :call
          @logger_proc = opts[:logger]
        else
          @logger = logger
        end
      end

      @path_selector = build_path_selector(opts[:path_selector])

      return unless block_given?

      if block.arity == 1
        block.call(self)
      else
        instance_eval(&block)
      end
    end

    def debug?
      @debug_mode
    end

    def allow(&block)
      all_resources << (resources = Resources.new)

      if block.arity == 1
        block.call(resources)
      else
        resources.instance_eval(&block)
      end
    end

    def call(env)
      env[HTTP_ORIGIN] ||= env[HTTP_X_ORIGIN] if env[HTTP_X_ORIGIN]

      selection = select_path(env)
      env[PATH_SELECTION_KEY] = selection if selection.valid?
      path = selection.valid? ? selection.match_path : evaluate_path(env)

      add_headers = nil
      if env[HTTP_ORIGIN]
        debug(env) do
          ['Incoming Headers:',
           "  Origin: #{env[HTTP_ORIGIN]}",
           "  Path-Info: #{path}",
           "  Path-Selection: #{selection.description}",
           "  Access-Control-Request-Method: #{env[HTTP_ACCESS_CONTROL_REQUEST_METHOD]}",
           "  Access-Control-Request-Headers: #{env[HTTP_ACCESS_CONTROL_REQUEST_HEADERS]}"].join("\n")
        end

        if env[REQUEST_METHOD] == OPTIONS && env[HTTP_ACCESS_CONTROL_REQUEST_METHOD]
          return [400, {}, []] unless Rack::Utils.valid_path?(path)

          headers = process_preflight(env, selection)
          debug(env) do
            "Preflight Headers:\n" +
              headers.collect { |kv| "  #{kv.join(': ')}" }.join("\n")
          end
          return [200, headers, []]
        else
          add_headers = process_cors(env, selection)
        end
      else
        Result.miss(env, Result::MISS_NO_ORIGIN)
        selection.resource = resource_for_path(path) if selection.valid?
      end

      # This call must be done BEFORE calling the app because for some reason
      # env[PATH_INFO] gets changed after that and it won't match. (At least
      # in rails 4.1.6)
      vary_resource = selection.valid? ? selection.resource : resource_for_path(path)

      status, headers, body = @app.call env

      if add_headers
        headers = add_headers.merge(headers)
        debug(env) do
          add_headers.each_pair do |key, value|
            headers["x-rack-cors-original-#{key}"] = value if headers.key?(key)
          end
        end
      end

      # Vary header should ALWAYS mention Origin if there's ANY chance for the
      # response to be different depending on the Origin header value.
      # Better explained here: http://www.fastly.com/blog/best-practices-for-using-the-vary-header/
      if vary_resource
        vary = headers['vary']
        cors_vary_headers = if vary_resource.vary_headers&.any?
                              vary_resource.vary_headers
                            else
                              DEFAULT_VARY_HEADERS
                            end
        headers['vary'] = ((vary ? [vary].flatten.map { |v| v.split(/,\s*/) }.flatten : []) + cors_vary_headers).uniq.join(', ')
      end

      result = env[ENV_KEY]
      result.append_header(headers) if debug? && result

      [status, headers, body]
    end

    # The shared path selection for a request. A request guard or other
    # middleware reads this (or the same key from the environment) to confirm it
    # is looking at the resource Rack::Cors selected. When Rack::Cors has not
    # run yet, the configured selector is consulted.
    def path_selection(env)
      env[PATH_SELECTION_KEY] || select_path(env)
    end

    protected

    def debug(env, message = nil, &block)
      (@logger || select_logger(env)).debug(message, &block) if debug?
    end

    def select_logger(env)
      @logger = if @logger_proc
                  logger_proc = @logger_proc
                  @logger_proc = nil
                  logger_proc.call

                elsif defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
                  Rails.logger

                elsif env[RACK_LOGGER]
                  env[RACK_LOGGER]

                else
                  ::Logger.new(STDOUT).tap { |logger| logger.level = ::Logger::Severity::DEBUG }
                end
    end

    def evaluate_path(env)
      path = env[PATH_INFO]

      if path
        path = Rack::Utils.unescape_path(path)

        path = Rack::Utils.clean_path_info(path) if Rack::Utils.valid_path?(path)
      end

      path
    end

    def build_path_selector(selector)
      case selector
      when nil, false
        PathSelector.new { |selection| resource_for_path(selection.match_path) }
      when PathSelector
        selector
      when Method, Proc
        selector
      else
        raise ArgumentError, "path_selector must respond to #call or #select, got #{selector.inspect}"
      end
    end

    def select_path(env)
      selection = if @path_selector.respond_to?(:select)
                    @path_selector.select(env)
                  else
                    @path_selector.call(env)
                  end

      unless selection.is_a?(PathSelection)
        raise TypeError, "path_selector must return a Rack::Cors::PathSelection, got #{selection.inspect}"
      end

      selection
    end

    def all_resources
      @all_resources ||= []
    end

    def process_preflight(env, selection)
      result = Result.preflight(env)
      result.path_selection = selection

      resource, error = match_selection(selection, env)
      unless resource
        result.miss(error)
        return {}
      end

      selection.resource = resource
      result.resource = resource
      resource.process_preflight(env, result)
    end

    def process_cors(env, selection)
      resource, error = match_selection(selection, env)
      if resource
        result = Result.hit(env)
        selection.resource = resource
        result.resource = resource
        result.path_selection = selection
        resource.to_headers(env)

      else
        result = Result.miss(env, error)
        result.path_selection = selection
        nil
      end
    end

    def resource_for_path(path_info)
      all_resources.each do |r|
        found = r.resource_for_path(path_info)
        return found if found
      end
      nil
    end

    def match_selection(selection, env)
      origin = env[HTTP_ORIGIN]

      origin_matched = false
      all_resources.each do |r|
        next unless r.allow_origin?(origin, env)

        origin_matched = true
        found = r.match_selection(selection, env)
        return [found, nil] if found
      end

      [nil, origin_matched ? Result::MISS_NO_PATH : Result::MISS_NO_ORIGIN]
    end
  end
end
