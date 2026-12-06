# frozen_string_literal: true

# Executable evidence for named Rack::Test sessions.
#
# Run from the rack-test checkout:
#   ruby -Ilib review/session_probe.rb
#
# Exit status is non-zero if any invariant is violated.

require 'rack/test'

def build_app(tag, cookie_name)
  core = lambda do |env|
    env['review.app_tag'] = tag
    raise "app raised in #{tag}" if env['PATH_INFO'] == '/boom'

    headers = {
      'content-type' => 'text/plain',
      'set-cookie' => "#{cookie_name}=from-#{tag}; Path=/",
      'x-review-app' => tag,
    }
    [200, headers, ["#{tag}:#{env['PATH_INFO']}"]]
  end

  lambda do |env|
    env['review.middleware_tag'] = "mw-#{tag}"
    status, headers, body = core.call(env)
    headers['x-review-middleware'] = "mw-#{tag}"
    [status, headers, body]
  end
end

APP_A = build_app('A', 'a')
APP_B = build_app('B', 'b')

class Harness
  include Rack::Test::Methods

  attr_accessor :app

  def initialize(app)
    @app = app
  end
end

def oid(object)
  object&.object_id
end

def sessions(harness)
  harness.instance_variable_get(:@_rack_test_sessions) || {}
end

def summary(harness, label)
  session = harness.current_session
  app = session.instance_variable_get(:@app)
  request = session.instance_variable_get(:@last_request)
  response = session.instance_variable_get(:@last_response)
  jar = session.cookie_jar
  {
    label: label,
    current_session: oid(session),
    app: oid(app),
    app_tag: app.equal?(APP_A) ? 'A' : (app.equal?(APP_B) ? 'B' : '?'),
    jar: oid(jar),
    jar_hash: jar.to_hash,
    last_request: oid(request),
    request_env_app: request&.env&.fetch('review.app_tag', nil),
    request_env_mw: request&.env&.fetch('review.middleware_tag', nil),
    request_path: request&.path_info,
    last_response: oid(response),
    response_app_header: response&.headers&.fetch('x-review-app', nil),
    response_body: response&.body,
  }
end

def print_summary(harness, label)
  puts summary(harness, label).map { |key, value| "#{key}=#{value.inspect}" }.join(' ')
end

FAILURES = []

def check(label, condition, detail = nil)
  if condition
    puts "PASS #{label}"
  else
    FAILURES << label
    puts "FAIL #{label}#{detail ? " (#{detail})" : ''}"
  end
end

def short(object)
  "0x#{object.object_id.to_s(16)}"
end

puts '== 1. default memoization =='
harness = Harness.new(APP_A)
harness.get('/seed')
default_session = harness.current_session
first_request = default_session.last_request
first_response = default_session.last_response
print_summary(harness, 'after_first_default_get')
check('current_session is rack_test_session(:default)',
      default_session.equal?(harness.rack_test_session(:default)))
check('current_session is rack_test_session()',
      default_session.equal?(harness.rack_test_session))
check('second call returns same default session',
      default_session.equal?(harness.rack_test_session(:default)))
check('nil name always builds a new session',
      harness.rack_test_session(nil) != harness.rack_test_session(nil))
harness.with_session(:default) do
  check('with_session(:default) reuses the implicit default session',
        harness.current_session.equal?(default_session))
  check('with_session(:default) reuses the default jar',
        harness.current_session.cookie_jar.to_hash == {'a' => 'from-A'})
end

puts "\n== 2. named switch, then block raises after an OK request =="
named_inside = nil
begin
  harness.with_session(:named) do
    named_inside = harness.current_session
    print_summary(harness, 'inside_named_before_request')
    harness.get('/same-route')
    print_summary(harness, 'inside_named_after_request')
    raise 'block raised after named request'
  end
rescue RuntimeError => error
  puts "rescued=#{error.class}:#{error.message}"
end
print_summary(harness, 'after_abort')
check('with_session ensure restores the previous default session',
      harness.current_session.equal?(default_session))
check('default last_request is still the pre-block request',
      harness.current_session.last_request.equal?(first_request))
check('default last_response is still the pre-block response',
      harness.current_session.last_response.equal?(first_response))
check('named session object survives in its slot',
      !sessions(harness)[:named].nil? && sessions(harness)[:named].equal?(named_inside))
puts "named_slot=#{short(sessions(harness)[:named])} default=#{short(default_session)}"

puts "\n== 3. same named session after abort =="
harness.with_session(:named) do
  print_summary(harness, 'named_reentry')
  check('re-entry reuses the same named Session object',
        harness.current_session.equal?(named_inside))
  check('re-entry reuses the named jar',
        harness.current_session.cookie_jar.to_hash == {'a' => 'from-A'})
  harness.get('/same-route')
  check('named request still targets app A', harness.last_request.env['review.app_tag'] == 'A')
  check('named middleware marker is mw-A', harness.last_request.env['review.middleware_tag'] == 'mw-A')
  check('named response body is from app A', harness.last_response.body == 'A:/same-route')
end
harness.get('/same-route')
print_summary(harness, 'default_after_named_abort')
check('default request targets app A', harness.last_request.env['review.app_tag'] == 'A')
check('default request path is not the named path', harness.last_request.path_info == '/same-route')

puts "\n== 4. app raises while current session is named =="
default_request_before_app_raise = default_session.last_request
default_response_before_app_raise = default_session.last_response
default_jar_before_app_raise = default_session.cookie_jar
before_app_error_jar = nil
begin
  harness.with_session(:named) do
    before_app_error_jar = harness.current_session.cookie_jar.dup
    begin
      harness.get('/boom')
    rescue RuntimeError => error
      puts "inside rescue=#{error.class}:#{error.message}"
      print_summary(harness, 'inside_named_after_app_raise')
      check('inside rescue, current session is still named',
            harness.current_session.equal?(named_inside))
      check('last_request is the failed named request',
            harness.last_request.path_info == '/boom')
      check('last_response remains the previous named response',
            harness.last_response.body == 'A:/same-route')
      check('failed request did not merge a new cookie',
            harness.current_session.cookie_jar.to_hash == before_app_error_jar.to_hash)
    end
  end
rescue RuntimeError => error
  puts "outside rescue=#{error.class}:#{error.message}"
end
print_summary(harness, 'after_app_raise_with_session')
check('after with_session, delegated last_request is default chain',
      harness.last_request.path_info != '/boom')
check('default last_request is unchanged',
      harness.current_session.last_request.equal?(default_request_before_app_raise))
check('default last_response is unchanged',
      harness.current_session.last_response.equal?(default_response_before_app_raise))
check('default jar identity is unchanged',
      harness.current_session.cookie_jar.equal?(default_jar_before_app_raise))
check('named failed request did not write into the default jar',
      default_session.cookie_jar.to_hash == {'a' => 'from-A'})

puts "\n== 5. restore_state scope =="
default_session.restore_state do
  harness.with_session(:named) do
    harness.get('/same-route')
  end
end
# restore_state is a Session-level snapshot. It does not know about the
# Rack::Test::Methods current-session pointer, so calling it directly on a
# non-current named Session still restores only that Session's state.
named_request_before = named_inside.last_request
named_response_before = named_inside.last_response
named_jar_before = named_inside.cookie_jar.dup
named_jar_identity = named_inside.cookie_jar
begin
  named_inside.restore_state do
    named_inside.get('/seed')
    raise 'restore_state block raised'
  end
rescue RuntimeError => error
  puts "restore rescue=#{error.class}:#{error.message}"
end
print_summary(harness, 'after_restore_state')
check('restore_state restores last_request', named_inside.last_request.equal?(named_request_before))
check('restore_state restores last_response', named_inside.last_response.equal?(named_response_before))
check('restore_state restores cookie jar copy', named_inside.cookie_jar.to_hash == named_jar_before.to_hash)
check('restore_state replaces the jar with a pre-block copy',
      !named_inside.cookie_jar.equal?(named_jar_identity))
check('restore_state does not change the Methods current session',
      harness.current_session.equal?(default_session))

puts "\n== 6. host app changed but session kept =="
swapped = Harness.new(APP_A)
swapped.get('/seed')
swapped_default = swapped.current_session
swapped_default_app = swapped_default.instance_variable_get(:@app)
swapped.with_session(:kept) do
  swapped.get('/same-route')
end
kept_named = sessions(swapped)[:kept]
kept_named_app = kept_named.instance_variable_get(:@app)
puts "before_swap default_app=#{short(swapped_default_app)} named_app=#{short(kept_named_app)}"

swapped.app = APP_B
swapped.with_session(:kept) do
  print_summary(swapped, 'kept_named_after_host_swap')
  swapped.get('/same-route')
  check('kept named session still points at old app A',
        swapped.current_session.instance_variable_get(:@app).equal?(APP_A))
  check('kept named request went to app A', swapped.last_request.env['review.app_tag'] == 'A')
  check('kept named middleware marker is mw-A', swapped.last_request.env['review.middleware_tag'] == 'mw-A')
  check('kept named response header says A', swapped.last_response.headers['x-review-app'] == 'A')
  check('kept named jar still contains the a cookie', swapped.current_session.cookie_jar.to_hash == {'a' => 'from-A'})
end

swapped.with_session(:fresh) do
  print_summary(swapped, 'fresh_named_after_host_swap')
  swapped.get('/seed')
  check('fresh named session captures the current host app B',
        swapped.current_session.instance_variable_get(:@app).equal?(APP_B))
  check('fresh named request went to app B', swapped.last_request.env['review.app_tag'] == 'B')
  check('fresh named jar receives the b cookie', swapped.current_session.cookie_jar.to_hash == {'b' => 'from-B'})
end

swapped.get('/seed')
print_summary(swapped, 'default_after_host_swap')
check('memoized default still points at old app A',
      swapped.current_session.instance_variable_get(:@app).equal?(APP_A))
check('default request went to app A', swapped.last_request.env['review.app_tag'] == 'A')
check('default request uses the old jar', swapped.current_session.cookie_jar.to_hash == {'a' => 'from-A'})

puts "\n== 7. fresh harness against app B =="
fresh = Harness.new(APP_B)
fresh.get('/seed')
print_summary(fresh, 'fresh_default_with_new_app')
check('fresh default targets app B', fresh.last_request.env['review.app_tag'] == 'B')

puts
if FAILURES.empty?
  puts 'ALL CHECKS PASSED'
  exit 0
else
  puts "FAILED CHECKS: #{FAILURES.join(', ')}"
  exit 1
end
