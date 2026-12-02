# frozen_string_literal: true

require 'rack/builder'
require 'rack/lint'
require 'minitest/autorun'
require 'rack/test'
require 'rack/cors'

Rack::Test::Session.class_eval do
  unless defined? :options
    def options(uri, params = {}, env = {}, &block)
      env = env_for(uri, env.merge(method: 'OPTIONS', params: params))
      process_request(uri, env, &block)
    end
  end
end

Rack::Test::Methods.class_eval do
  def_delegator :current_session, :options
end

# Records every request that is allowed through to the application stack,
# so tests can tell a cache hit apart from a request that really ran.
class AppEntryLog
  attr_reader :entries

  def initialize(app, entries)
    @app = app
    @entries = entries
  end

  def call(env)
    @entries << [env['REQUEST_METHOD'], env['PATH_INFO']]
    @app.call(env)
  end
end

# In-memory stand-in for a shared proxy/browser preflight cache sitting in
# front of the Rack app. It only intercepts CORS preflights; plain OPTIONS
# and business responses always pass through to be handled by their own
# paths. A cached decision is only reused when the full preflight
# conditions match: origin, path, requested method and the normalized set
# of requested headers (case and list order are not significant).
class PreflightCacheProxy
  CacheEntry = Struct.new(:status, :headers, :body)

  attr_reader :hits, :misses

  def initialize(app, key_builder: nil)
    @app = app
    @key_builder = key_builder || method(:cache_key)
    @cache = {}
    @hits = []
    @misses = []
  end

  def call(env)
    return @app.call(env) unless preflight?(env)

    key = @key_builder.call(env)
    if (entry = @cache[key])
      @hits << key
      return [entry.status, entry.headers.dup, entry.body.dup]
    end

    @misses << key
    status, headers, body = @app.call(env)
    buffered = []
    body.each { |part| buffered << part }
    body.close if body.respond_to?(:close)
    @cache[key] = CacheEntry.new(status, headers, buffered)
    [status, headers.dup, buffered]
  end

  private

  def preflight?(env)
    env['REQUEST_METHOD'] == 'OPTIONS' &&
      env['HTTP_ORIGIN'] &&
      env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']
  end

  def cache_key(env)
    [
      env['HTTP_ORIGIN'],
      env['PATH_INFO'],
      env['HTTP_ACCESS_CONTROL_REQUEST_METHOD'].to_s.upcase,
      normalize_headers(env['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'])
    ]
  end

  def normalize_headers(value)
    value.to_s.split(',').map { |name| name.strip.downcase }.reject(&:empty?).sort.join(',')
  end
end

# Unsafe stand-in that reuses preflight decisions keyed only by origin and
# path. The regression cases below exist to pinpoint exactly this shape of
# cache: any cache whose key ignores the requested method or headers must
# fail them.
class NaivePreflightCacheProxy < PreflightCacheProxy
  def initialize(app)
    super(app, key_builder: ->(env) { [env['HTTP_ORIGIN'], env['PATH_INFO']] })
  end
end

describe 'preflight cache security regression' do
  include Rack::Test::Methods

  TRUSTED_ORIGIN = 'http://trusted.example'
  NEIGHBOR_ORIGIN = 'http://neighbor.example'

  # CORS-safelisted request headers a client may always send.
  SAFELISTED_HEADERS = %w[accept accept-language content-language content-type].freeze

  attr_reader :entry_log, :proxy

  def build_stack(cache_class)
    @entry_log = []
    entries = @entry_log
    business_app = lambda do |env|
      lang = env['HTTP_ACCEPT_LANGUAGE'] == 'fr' ? 'bonjour' : 'hello'
      [200, { 'content-type' => 'text/plain', 'vary' => 'Accept-Language' }, [lang]]
    end
    cors = Rack::Cors.new(business_app) do
      allow do
        origins TRUSTED_ORIGIN, NEIGHBOR_ORIGIN
        resource '/api', methods: %i[get put], headers: %w[x-domain-token x-requested-with]
        resource '/localized', methods: :get, headers: %w[x-domain-token]
      end
    end
    @proxy = cache_class.new(AppEntryLog.new(cors, entries))
    Rack::Lint.new(@proxy)
  end

  def app
    @app
  end

  def use_proxy(cache_class = PreflightCacheProxy)
    @app = build_stack(cache_class)
  end

  def preflight(origin, path, method: :get, headers: nil)
    header 'Origin', origin
    header 'Access-Control-Request-Method', method.to_s.upcase
    header 'Access-Control-Request-Headers', headers if headers
    options path
  end

  def allow_origin(response)
    response.headers['Access-Control-Allow-Origin']
  end

  def allow_headers(response)
    response.headers['Access-Control-Allow-Headers']
  end

  # Mimics the browser check: would the client release the actual request
  # with +headers_to_send+ after seeing this preflight response?
  def client_would_send?(response, headers_to_send)
    return false if allow_origin(response).nil?

    allowed = allow_headers(response).to_s.split(',').map { |name| name.strip.downcase }
    headers_to_send.all? do |name|
      SAFELISTED_HEADERS.include?(name.downcase) || allowed.include?(name.downcase)
    end
  end

  describe 'with a condition-aware cache' do
    before { use_proxy }

    it 'reuses an approved preflight for a semantically identical request' do
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token, X-Requested-With'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(allow_headers(last_response)).must_equal 'X-Domain-Token, X-Requested-With'
      _(entry_log.length).must_equal 1
      _(proxy.misses.length).must_equal 1
      _(proxy.hits).must_be_empty

      # Same meaning, different case and list order: served from cache.
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'x-requested-with,x-domain-token'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 1
      _(proxy.hits.length).must_equal 1
      _(client_would_send?(last_response, ['X-Domain-Token', 'X-Requested-With'])).must_equal true
    end

    it 'does not reuse an approved preflight when unregistered headers are requested' do
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 1

      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token, X-Not-Registered'
      _(allow_origin(last_response)).must_be_nil
      _(entry_log.length).must_equal 2
      _(proxy.hits).must_be_empty
      _(client_would_send?(last_response, ['X-Domain-Token', 'X-Not-Registered'])).must_equal false

      # The denial itself may be cached, but only for those exact conditions.
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'x-not-registered, X-Domain-Token'
      _(allow_origin(last_response)).must_be_nil
      _(entry_log.length).must_equal 2
      _(proxy.hits.length).must_equal 1
      _(client_would_send?(last_response, ['X-Not-Registered'])).must_equal false
    end

    it 'treats same-status preflights with different requested headers as different decisions' do
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token'
      _(last_response.status).must_equal 200
      _(allow_headers(last_response)).must_equal 'X-Domain-Token'

      # Identical 200 status is not evidence of an identical decision.
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Requested-With'
      _(last_response.status).must_equal 200
      _(entry_log.length).must_equal 2
      _(allow_headers(last_response)).must_equal 'X-Requested-With'

      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'x-domain-token'
      _(entry_log.length).must_equal 2
      _(proxy.hits.length).must_equal 1
      _(allow_headers(last_response)).must_equal 'X-Domain-Token'
    end

    it 'scopes cached preflights to the origin' do
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 1

      preflight NEIGHBOR_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token'
      _(allow_origin(last_response)).must_equal NEIGHBOR_ORIGIN
      _(entry_log.length).must_equal 2
      _(proxy.hits).must_be_empty
    end

    it 'scopes cached preflights to the requested method' do
      preflight TRUSTED_ORIGIN, '/api', method: :get
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 1

      preflight TRUSTED_ORIGIN, '/api', method: :put
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 2
      _(proxy.hits).must_be_empty
    end

    it 'lets plain OPTIONS requests through to the app every time' do
      header 'Origin', TRUSTED_ORIGIN
      options '/api'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(last_response.body).must_equal 'hello'

      options '/api'
      _(entry_log.length).must_equal 2
      _(proxy.hits).must_be_empty
      _(proxy.misses).must_be_empty
    end

    it 'never caches business responses and preserves their own cache dimensions' do
      header 'Origin', TRUSTED_ORIGIN
      header 'Accept-Language', 'fr'
      get '/localized'
      _(last_response.body).must_equal 'bonjour'
      _(last_response.headers['Vary']).must_equal 'Accept-Language, Origin'

      header 'Accept-Language', 'en'
      get '/localized'
      _(last_response.body).must_equal 'hello'
      _(entry_log.length).must_equal 2
      _(proxy.hits).must_be_empty
      _(proxy.misses).must_be_empty

      # A 200 preflight for the same path must not stand in for the 200
      # business response, and vice versa.
      preflight TRUSTED_ORIGIN, '/localized', method: :get, headers: 'X-Domain-Token'
      _(last_response.status).must_equal 200
      _(entry_log.length).must_equal 3

      get '/localized'
      _(last_response.status).must_equal 200
      _(last_response.body).must_equal 'hello'
      _(entry_log.length).must_equal 4
    end
  end

  describe 'with a stand-in keyed only by origin and path' do
    before { use_proxy NaivePreflightCacheProxy }

    it 'wrongly reuses an approval for unregistered headers, which the cases above reject' do
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token'
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(entry_log.length).must_equal 1

      # The unsafe stand-in serves the cached approval without ever asking
      # the app, so the client releases a request on the strength of a
      # decision the server never made for these conditions: a fresh
      # preflight for 'X-Domain-Token, X-Not-Registered' is a denial (see
      # the condition-aware cases above, which reject exactly this keying).
      preflight TRUSTED_ORIGIN, '/api', method: :put, headers: 'X-Domain-Token, X-Not-Registered'
      _(entry_log.length).must_equal 1
      _(proxy.hits.length).must_equal 1
      _(allow_origin(last_response)).must_equal TRUSTED_ORIGIN
      _(allow_headers(last_response)).must_equal 'X-Domain-Token'
      _(client_would_send?(last_response, ['X-Domain-Token'])).must_equal true
    end
  end
end
