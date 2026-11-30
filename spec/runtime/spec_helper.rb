# frozen_string_literal: true

# Boots the minimal Rails demo app in-process and exposes shared helpers for the
# runtime logging configuration specs. This is a standalone helper: it does not
# load the gem's spec/spec_helper (which starts SimpleCov), so the harness owns
# its lifecycle.
$LOAD_PATH.unshift(File.expand_path('../../demo', __dir__))
$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))

require 'rack/test'
require 'boot'

module RuntimeHarness
  def boot
    @boot ||= Demo::Boot.instance
  end

  def app
    boot.app
  end

  def manager
    boot.manager
  end

  def coordinator
    boot.coordinator
  end

  def native_sink
    boot.native_sink
  end

  def lograge_sink
    boot.lograge_sink
  end

  def admin_sink
    boot.admin_sink
  end

  def request(path = '/hello?id=spec')
    get(path)
    last_response
  end

  def reset_sinks!
    native_sink.reset!
    lograge_sink.reset!
    admin_sink.reset!
  end

  def gating_listeners
    listeners = ActiveSupport::Notifications.notifier
                                   .all_listeners_for('process_action.action_controller')
    listeners.count do |listener|
      listener.instance_variable_get('@delegate').class.ancestors.include?(LogRuntime::GatingSubscriber)
    end
  end

  # Run a request that parks inside the controller, run +switch+ while it is
  # parked, then release it. Returns [status, native_lines, lograge_lines].
  def in_flight_request(switch)
    Demo::WelcomeController.reset_barrier!
    barrier = Demo::WelcomeController.barrier
    status = []
    thread = Thread.new do
      env = Rack::MockRequest.env_for('/slow')
      code, _headers, body = app.call(env)
      status << code
      body.close
    end
    barrier[:entered].pop
    sleep 0.03
    switch.call
    barrier[:release] << true
    thread.join(10) or raise 'in-flight request did not finish'
    [status.first, native_sink.lines, lograge_sink.lines]
  end
end

RSpec.configure do |config|
  config.include Rack::Test::Methods
  config.include RuntimeHarness

  config.before do
    # All examples share one process-wide Rails app. Restore a clean native
    # baseline and empty sinks before each, and clear any request-local state a
    # previous (possibly threaded) example left behind.
    RequestStore.clear!
    boot.coordinator.reset!
    reset_sinks!
  end

  config.after do
    RequestStore.clear!
  end

  config.expect_with :rspec do |c|
    c.syntax = :expect
  end
end
