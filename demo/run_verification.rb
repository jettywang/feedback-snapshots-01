# frozen_string_literal: true

# End-to-end, human-readable verification of the runtime request-logging
# configuration switch. Run from the repo root with:
#
#   .feedback/bundle-env exec ruby -Ilib -Idemo demo/run_verification.rb
#
# It drives a real in-process Rails app and checks, at each phase, the HTTP
# status, the lines Rails and Lograge each wrote, the active configuration, and
# the number of live callbacks. It also forces a partial-registration failure
# and parks a request inside a controller across a switch.

require 'boot'
require 'rack/test'

boot = Demo::Boot.instance
include Rack::Test::Methods
def app
  Demo::Boot.instance.app
end

def heading(title)
  puts
  padding = [64 - title.length, 1].max
  puts "== #{title} #{'=' * padding}"
end

def logline(label, sink)
  puts "  #{label} (#{sink.lines.size} lines)"
  sink.lines.each { |line| puts "      | #{line}" }
end

def gating_count
  ActiveSupport::Notifications.notifier
           .all_listeners_for('process_action.action_controller')
           .count { |l| l.instance_variable_get('@delegate').class.ancestors.include?(LogRuntime::GatingSubscriber) }
end

def check(label, condition)
  puts "  [#{condition ? 'PASS' : 'FAIL'}] #{label}"
  raise "assertion failed: #{label}" unless condition
end

heading '0. Reset to a clean native baseline'
boot.coordinator.reset!
boot.native_sink.reset!
boot.lograge_sink.reset!

heading '1. Native Rails configuration'
response = get('/hello?id=native')
puts "  GET /hello -> HTTP #{last_response.status}"
logline('Rails native sink', boot.native_sink)
logline('Lograge sink', boot.lograge_sink)
check('status 200', last_response.status == 200)
check('mode is native', boot.current.mode == :native)
check('Rails wrote a Started line', boot.native_sink.lines.grep(/Started GET/).any?)
check('Rails wrote a Completed line', boot.native_sink.lines.grep(/Completed 200/).any?)
check('Lograge wrote nothing', boot.lograge_sink.lines.empty?)
check("generation=#{boot.current.generation}", boot.current.generation >= 1)

heading '2. Publish dual output (keep native Rails log + add Lograge)'
boot.coordinator.publish(mode: :dual)
boot.native_sink.reset!
boot.lograge_sink.reset!
response = get('/hello?id=dual')
puts "  GET /hello -> HTTP #{last_response.status}; mode=#{boot.current.mode} gen=#{boot.current.generation}"
logline('Rails native sink', boot.native_sink)
logline('Lograge sink', boot.lograge_sink)
check('status 200', last_response.status == 200)
check('mode is dual', boot.current.mode == :dual)
check('Rails still writes Started/Completed', boot.native_sink.lines.grep(/Started GET/).any? &&
      boot.native_sink.lines.grep(/Completed 200/).any?)
check('exactly one Lograge line', boot.lograge_sink.lines.size == 1)
check('Lograge line carries status/path', boot.lograge_sink.lines.last.include?('status=200') &&
      boot.lograge_sink.lines.last.include?('path=/hello'))

heading '3. Publish lean, but force a failure after partial registration'
listeners_before = gating_count
gen_before = boot.current.generation
begin
  boot.coordinator.publish(mode: :lean, inject_failure_after: 0)
  check('publish raised PublishFailed', false)
rescue LogRuntime::Manager::PublishFailed => e
  check("publish raised PublishFailed at '#{e.failed_step}'", e.failed_step == 'attach_lograge_subscriber')
end
puts "  active mode still #{boot.current.mode} (gen #{boot.current.generation}); gating listeners=#{gating_count}"
check('configuration unchanged (still dual)', boot.current.mode == :dual)
check('generation unchanged', boot.current.generation == gen_before)
check('no leaked listeners', gating_count == listeners_before)
boot.native_sink.reset!
boot.lograge_sink.reset!
response = get('/hello?id=surviving')
puts "  GET /hello after failed publish -> HTTP #{last_response.status}"
check('surviving dual config still serves 200', last_response.status == 200)
check('surviving config still emits one Lograge line', boot.lograge_sink.lines.size == 1)
check('surviving config still emits Rails lines', boot.native_sink.lines.grep(/Started GET/).any?)

heading '4. Publish lean output (only the condensed Lograge line)'
boot.coordinator.publish(mode: :lean)
boot.native_sink.reset!
boot.lograge_sink.reset!
response = get('/hello?id=lean')
puts "  GET /hello -> HTTP #{last_response.status}; mode=#{boot.current.mode} gen=#{boot.current.generation}"
logline('Rails native sink', boot.native_sink)
logline('Lograge sink', boot.lograge_sink)
check('status 200', last_response.status == 200)
check('mode is lean', boot.current.mode == :lean)
check('Rails native sink is empty', boot.native_sink.lines.empty?)
check('exactly one Lograge line', boot.lograge_sink.lines.size == 1)

heading '5. Repeated publish does not stack callbacks'
5.times { boot.coordinator.publish(mode: :dual) }
4.times { |i| boot.coordinator.publish(mode: i.even? ? :lean : :dual) }
puts "  after 9 more publishes: gating process_action listeners=#{gating_count}"
check('exactly one gating listener remains', gating_count == 1)

heading '6. In-flight request crosses a switch (dual -> lean) before returning'
boot.coordinator.publish(mode: :dual)
boot.native_sink.reset!
boot.lograge_sink.reset!
Demo::WelcomeController.reset_barrier!
barrier = Demo::WelcomeController.barrier
status_holder = []
thread = Thread.new do
  env = Rack::MockRequest.env_for('/slow')
  code, _headers, body = app.call(env)
  status_holder << code
  body.close
end
barrier[:entered].pop
sleep 0.05
puts "  request parked in controller; switching dual -> lean"
boot.coordinator.publish(mode: :lean)
puts "  active config now #{boot.current.mode}; releasing parked request"
barrier[:release] << true
thread.join(10) or raise('in-flight request hung')
puts "  parked request returned HTTP #{status_holder.first}"
logline('Rails native sink', boot.native_sink)
logline('Lograge sink', boot.lograge_sink)
check('in-flight status 200', status_holder.first == 200)
check('it kept its entered dual Rails lines', boot.native_sink.lines.grep(/Started GET/).any? &&
      boot.native_sink.lines.grep(/Completed 200/).any?)
check('it produced exactly one Lograge line (never two lean passes)', boot.lograge_sink.lines.size == 1)
check('config for new requests is now lean', boot.current.mode == :lean)

heading '7. Revert restores native Rails processing'
boot.coordinator.revert
boot.native_sink.reset!
boot.lograge_sink.reset!
response = get('/hello?id=reverted')
puts "  GET /hello -> HTTP #{last_response.status}; mode=#{boot.current.mode} gen=#{boot.current.generation}"
logline('Rails native sink', boot.native_sink)
logline('Lograge sink', boot.lograge_sink)
check('status 200', last_response.status == 200)
check('mode back to native', boot.current.mode == :native)
check('Rails Started/Completed restored', boot.native_sink.lines.grep(/Started GET/).any? &&
      boot.native_sink.lines.grep(/Completed 200/).any?)
check('Lograge fully detached', gating_count.zero? && boot.lograge_sink.lines.empty?)

puts
puts 'All runtime logging switch checks passed.'
