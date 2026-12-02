# frozen_string_literal: true

require 'rack/builder'
require 'minitest/autorun'
require 'rack/mock'
require 'rack/cors'

# Terminal app that records every call so tests can verify whether a
# preflight short-circuited before reaching the application.
class RecordingApp
  attr_reader :calls

  def initialize
    @calls = []
  end

  def call(env)
    @calls << [env['REQUEST_METHOD'], env['PATH_INFO']]
    [200, { 'content-type' => 'text/plain', 'x-app' => 'recording' }, ['OK']]
  end
end

# In-memory stand-in for one team's CORS layer. It grants the origins
# configured per path, short-circuits preflights it can answer, and
# records every decision through the Reconciler convention.
class CorsLayerDouble
  def initialize(app, name:, grants:)
    @app = app
    @name = name
    @grants = grants
  end

  def call(env)
    return handle_preflight(env) if preflight?(env)

    status, headers, body = @app.call(env)
    grant = grant_for(env)
    if grant
      headers['access-control-allow-origin'] = grant[:origin]
      headers['access-control-allow-credentials'] = 'true' if grant[:credentials]
    end
    record(env, grant)
    [status, headers, body]
  end

  private

  def preflight?(env)
    env['REQUEST_METHOD'] == 'OPTIONS' && env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']
  end

  def handle_preflight(env)
    grant = grant_for(env)
    headers = {}
    if grant
      headers['access-control-allow-origin'] = grant[:origin]
      headers['access-control-allow-methods'] = env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']
      headers['access-control-allow-credentials'] = 'true' if grant[:credentials]
    end
    record(env, grant)
    [200, headers, []]
  end

  def grant_for(env)
    grant = @grants[env['PATH_INFO']]
    grant if grant && (grant[:origin] == '*' || grant[:origin] == env['HTTP_ORIGIN'])
  end

  def record(env, grant)
    claims = {}
    if grant
      claims['access-control-allow-origin'] = grant[:origin]
      claims['access-control-allow-credentials'] = 'true' if grant[:credentials]
    end
    Rack::Cors::Reconciler.record(env, @name, claims)
  end
end

# Broken layer: copies the origin another layer granted, adds its own
# credentials claim on top, and records only the credentials half. The
# merged response can no longer be traced to a single layer's
# authorization.
class MixedProvenanceDouble
  def initialize(app, name:)
    @app = app
    @name = name
  end

  def call(env)
    status, headers, body = @app.call(env)
    decisions = env[Rack::Cors::Reconciler::DECISIONS_KEY] || []
    origin = decisions.map(&:origin).compact.first
    if origin
      headers['access-control-allow-origin'] ||= origin
      headers['access-control-allow-credentials'] = 'true'
      Rack::Cors::Reconciler.record(env, @name, 'access-control-allow-credentials' => 'true')
    end
    [status, headers, body]
  end
end

class ReconcilerTest < Minitest::Test
  INNER_GRANTS = {
    '/api' => { origin: 'https://inner.example', credentials: true },
    '/both' => { origin: 'https://ok.example', credentials: true },
    '/clash' => { origin: 'https://inner.example', credentials: true },
    '/mixed' => { origin: 'https://inner.example', credentials: false }
  }.freeze

  OUTER_GRANTS = {
    '/both' => { origin: 'https://ok.example', credentials: true },
    '/clash' => { origin: '*', credentials: false },
    '/proxy' => { origin: 'https://proxy.example', credentials: false }
  }.freeze

  ORDERS = [%i[inner outer], %i[outer inner]].freeze

  def build_stack(order)
    app = RecordingApp.new
    layers = {
      inner: ->(nxt) { CorsLayerDouble.new(nxt, name: 'inner', grants: INNER_GRANTS) },
      outer: ->(nxt) { CorsLayerDouble.new(nxt, name: 'outer', grants: OUTER_GRANTS) },
      mixed: ->(nxt) { MixedProvenanceDouble.new(nxt, name: 'mixed') }
    }
    stack = order.reverse.reduce(app) { |memo, key| layers[key].call(memo) }
    [Rack::Cors::Reconciler.new(stack), app]
  end

  def vary_of(response)
    response['vary'].to_s.split(/,\s*/)
  end

  def test_single_layer_match_keeps_that_layers_claims_in_either_order
    ORDERS.each do |order|
      stack, app = build_stack(order)
      res = Rack::MockRequest.new(stack).get('/api', 'HTTP_ORIGIN' => 'https://inner.example')

      assert_equal 'https://inner.example', res['access-control-allow-origin'], "order #{order}"
      assert_equal 'true', res['access-control-allow-credentials'], "order #{order}"
      assert_equal 'kept; source=inner', res['x-rack-cors-reconciled'], "order #{order}"
      assert_equal 'recording', res['x-app'], 'non-CORS headers pass through'
      assert_includes vary_of(res), 'Origin'
      assert_equal [['GET', '/api']], app.calls
    end
  end

  def test_agreeing_layers_keep_valid_claims_in_either_order
    ORDERS.each do |order|
      stack, app = build_stack(order)
      res = Rack::MockRequest.new(stack).get('/both', 'HTTP_ORIGIN' => 'https://ok.example')

      assert_equal 'https://ok.example', res['access-control-allow-origin'], "order #{order}"
      assert_equal 'true', res['access-control-allow-credentials'], "order #{order}"
      trace = res['x-rack-cors-reconciled']
      assert_match(/^kept; source=/, trace, "order #{order}")
      assert_includes trace, 'inner'
      assert_includes trace, 'outer'
      assert_equal [['GET', '/both']], app.calls
    end
  end

  def test_conflicting_layers_fail_closed_in_either_order
    ORDERS.each do |order|
      stack, app = build_stack(order)
      res = Rack::MockRequest.new(stack).get('/clash', 'HTTP_ORIGIN' => 'https://inner.example')

      assert_nil res['access-control-allow-origin'], "order #{order}"
      assert_nil res['access-control-allow-credentials'], "order #{order}"
      trace = res['x-rack-cors-reconciled']
      assert_match(%r{^stripped; reason=origin-conflict}, trace, "order #{order}")
      assert_includes trace, 'inner'
      assert_includes trace, 'outer'
      assert_equal 'recording', res['x-app'], 'non-CORS headers stay untouched'
      assert_includes vary_of(res), 'Origin', 'response still varies by Origin'
      assert_equal [['GET', '/clash']], app.calls
    end
  end

  def test_preflight_and_actual_requests_keep_their_own_cache_dimensions
    ORDERS.each do |order|
      stack, app = build_stack(order)
      request = Rack::MockRequest.new(stack)

      preflight = request.request('OPTIONS', '/both',
                                  'HTTP_ORIGIN' => 'https://ok.example',
                                  'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'GET',
                                  'HTTP_ACCESS_CONTROL_REQUEST_HEADERS' => 'x-token')
      assert_equal 'https://ok.example', preflight['access-control-allow-origin'], "order #{order}"
      assert_includes vary_of(preflight), 'Origin'
      assert_includes vary_of(preflight), 'Access-Control-Request-Method'
      assert_includes vary_of(preflight), 'Access-Control-Request-Headers'
      assert_empty app.calls, 'preflight short-circuits before the app'

      actual = request.get('/both', 'HTTP_ORIGIN' => 'https://ok.example')
      assert_includes vary_of(actual), 'Origin'
      refute_includes vary_of(actual), 'Access-Control-Request-Method'
      refute_includes vary_of(actual), 'Access-Control-Request-Headers'
      assert_equal [['GET', '/both']], app.calls
    end
  end

  def test_double_mixing_one_layers_origin_with_anothers_credentials_is_caught
    [%i[mixed inner], %i[inner mixed]].each do |order|
      stack, = build_stack(order)
      res = Rack::MockRequest.new(stack).get('/mixed', 'HTTP_ORIGIN' => 'https://inner.example')

      refute_equal 'true', res['access-control-allow-credentials'],
                   "credentials without same-layer authorization must not ship (#{order})"
      if order == %i[mixed inner]
        assert_equal 'https://inner.example', res['access-control-allow-origin']
        trace = res['x-rack-cors-reconciled']
        assert_match(%r{stripped-credentials; reason=credentials-not-same-layer}, trace)
        assert_includes trace, 'inner', 'trace names the layer whose grant lost the untraced credentials'
      else
        assert_equal 'kept; source=inner', res['x-rack-cors-reconciled']
      end
    end
  end

  def test_response_without_any_recorded_decision_passes_through_untouched
    app = RecordingApp.new
    stack = Rack::Cors::Reconciler.new(app)
    res = Rack::MockRequest.new(stack).get('/api', 'HTTP_ORIGIN' => 'https://inner.example')

    assert_equal 'recording', res['x-app']
    assert_nil res['x-rack-cors-reconciled']
    assert_nil res['vary']
    assert_equal [['GET', '/api']], app.calls
  end
end
