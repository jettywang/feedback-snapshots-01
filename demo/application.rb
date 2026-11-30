# frozen_string_literal: true

require 'logger'
require 'stringio'
require 'rails'
require 'active_support/all'
require 'action_controller/railtie'
require 'request_store'
require 'lograge'

$LOAD_PATH.unshift(File.expand_path(__dir__))
require 'log_runtime'

module Demo
  class Application < Rails::Application
    config.eager_load = false
    config.secret_key_base = 'log-runtime-demo-secret-key-base'
    config.logger = Logger.new($stdout)
    config.action_dispatch.show_exceptions = :none
    config.hosts.clear if config.respond_to?(:hosts)

    routes.append do
      get '/hello' => 'demo/welcome#hello'
      get '/slow'  => 'demo/welcome#slow'
    end
  end

  class WelcomeController < ActionController::Base
    # Coordination primitives allowing the harness to park a request inside the
    # controller while a configuration switch happens on another thread.
    # +entered+ is signalled once the controller action is running; +release+
    # gates when the action is allowed to render.
    def self.barrier
      @barrier ||= { entered: Queue.new, release: Queue.new }
    end

    def self.reset_barrier!
      @barrier = { entered: Queue.new, release: Queue.new }
    end

    def hello
      render plain: "hello-#{params[:id] || 'x'}"
    end

    def slow
      barrier = self.class.barrier
      barrier[:entered] << true
      # Block until the harness pushes a release token, after it has switched
      # the logging configuration.
      barrier[:release].pop
      render plain: 'slow-done'
    end
  end
end
