# frozen_string_literal: true

require 'rack/builder'
require 'rack/lint'
require 'minitest/autorun'
require 'rack/test'
require 'mocha/minitest'
require 'rack/cors'
require 'ostruct'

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

module Minitest::Assertions
  def assert_cors_success(response)
    assert !response.headers['Access-Control-Allow-Origin'].nil?, 'Expected a successful CORS response'
  end

  def assert_not_cors_success(response)
    assert response.headers['Access-Control-Allow-Origin'].nil?, 'Expected a failed CORS response'
  end
end

class CaptureResult
  def initialize(app, options = {})
    @app = app
    @result_holder = options[:holder]
  end

  def call(env)
    response = @app.call(env)
    @result_holder.cors_result = env[Rack::Cors::RACK_CORS]
    response
  end
end

# A recording guard callback. Rack::Cors calls it for both preflights and
# ordinary requests, so it sees the exact path selection CORS is about to use.
# The middleware below then honours the callbacks approval only when CORS and
# the guard agree on the actual resource.
class RecordingPathGuard
  LogEntry = Struct.new(:manager, :operation, :selection, :approved, :backend_called, :reason)

  def initialize(app, options = {})
    @app = app
    @log = options[:log]
    @approvals = options[:approvals] || {}
  end

  # The path selector handed to Rack::Cors.
  def as_selector
    proc { |env| select(env) }
  end

  def select(env)
    selection = Rack::Cors::PathSelection.for(env)
    env['guard.path'] = selection.path
    entry = LogEntry.new(env['HTTP_X_MANAGER'], operation(env), selection, approved?(env), false)
    env['guard.entry'] = entry
    @log << entry
    selection
  end

  def call(env)
    entry = env['guard.entry']
    selection = entry.selection
    cors_selection = env[Rack::Cors::RACK_CORS]&.path_selection

    return deny(entry, 'missing-selection') unless selection.valid?

    unless cors_selection && selection.same_actual_resource?(cors_selection)
      return deny(entry, 'path-mismatch')
    end

    result = env[Rack::Cors::RACK_CORS]
    declared_for_path = Rack::Cors::PathSelection.for(env) do |candidate|
      guard_rule_for(candidate.match_path)
    end

    # An ordinary route with no declared CORS resource keeps flowing to the
    # backend for its own application-level handling. A route that is declared
    # but whose origin or operation was rejected must not.
    unless declared_for_path.matched?
      entry.backend_called = true
      return @app.call(env)
    end

    return deny(entry, 'origin-rejected') unless result.hit?
    return deny(entry, 'operation-not-approved') unless entry.approved

    entry.backend_called = true
    @app.call(env)
  end

  # Rack middleware adapter around a prepared guard instance.
  class Middleware
    def initialize(app, options = {})
      @guard = options[:guard]
      @guard.app = app
    end

    def call(env)
      @guard.call(env)
    end
  end

  attr_writer :app

  private

  def deny(entry, reason)
    entry.reason = reason
    [403, { 'x-guard' => reason }, []]
  end

  DECLARED_PATHS = ['/read/items', '/write/items'].freeze

  def guard_rule_for(match_path)
    return match_path if DECLARED_PATHS.include?(match_path)

    nil
  end

  def approved?(env)
    entry = @approvals[env['HTTP_X_MANAGER']]
    return false unless entry

    entry[:operation] == operation(env) && entry[:paths].include?(env['guard.path'])
  end

  def operation(env)
    method = if env['REQUEST_METHOD'] == 'OPTIONS' && env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']
               env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']
             else
               env['REQUEST_METHOD']
             end
    method.to_s.upcase
  end
end

class FakeProxy
  def initialize(app, _options = {})
    @app = app
  end

  def call(env)
    status, headers, body = @app.call(env)
    headers['vary'] = %w[Origin User-Agent]
    [status, headers, body]
  end
end

Rack::MockResponse.infect_an_assertion :assert_cors_success, :must_render_cors_success, :only_one_argument
Rack::MockResponse.infect_an_assertion :assert_not_cors_success, :wont_render_cors_success, :only_one_argument

describe Rack::Cors do
  include Rack::Test::Methods

  attr_accessor :cors_result

  def load_app(name, options = {})
    test = self
    Rack::Builder.new do
      use CaptureResult, holder: test
      eval File.read(File.dirname(__FILE__) + "/#{name}.ru")
      use FakeProxy if options[:proxy]
      map('/') do
        run(lambda do |_env|
          [200, { 'content-type' => 'text/html' }, ['success']]
        end)
      end
    end
  end

  let(:app) { load_app('test') }

  it 'should support simple CORS request' do
    successful_cors_request
    _(cors_result).must_be :hit
  end

  it "should not return CORS headers if Origin header isn't present" do
    get '/'
    _(last_response).wont_render_cors_success
    _(cors_result).wont_be :hit
  end

  it 'should support OPTIONS CORS request' do
    successful_cors_request '/options', method: :options
  end

  it 'should support regex origins configuration' do
    successful_cors_request origin: 'http://192.168.0.1:1234'
  end

  it 'should support subdomain example' do
    successful_cors_request origin: 'http://subdomain.example.com'
  end

  it 'should support proc origins configuration' do
    successful_cors_request '/proc-origin', origin: 'http://10.10.10.10:3000'
  end

  it 'should support lambda origin configuration' do
    successful_cors_request '/lambda-origin', origin: 'http://10.10.10.10:3000'
  end

  it 'should support proc origins configuration (inverse)' do
    cors_request '/proc-origin', origin: 'http://bad.guy'
    _(last_response).wont_render_cors_success
  end

  it 'should not mix up path rules across origins' do
    header 'Origin', 'http://10.10.10.10:3000'
    get '/' # / is configured in a separate rule block
    _(last_response).wont_render_cors_success
  end

  it 'should support alternative X-Origin header' do
    header 'X-Origin', 'http://localhost:3000'
    get '/'
    _(last_response).must_render_cors_success
  end

  it 'should support expose header configuration' do
    successful_cors_request '/expose_single_header'
    _(last_response.headers['Access-Control-Expose-Headers']).must_equal 'expose-test'
  end

  it 'should support expose multiple header configuration' do
    successful_cors_request '/expose_multiple_headers'
    _(last_response.headers['Access-Control-Expose-Headers']).must_equal 'expose-test-1, expose-test-2'
  end

  # Explanation: http://www.fastly.com/blog/best-practices-for-using-the-vary-header/
  it "should add Vary header if resource matches even if Origin header isn't present" do
    get '/'
    _(last_response).wont_render_cors_success
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should add Vary header based on :vary option' do
    successful_cors_request '/vary_test'
    _(last_response.headers['Vary']).must_equal 'Origin, Host'
  end

  it 'decode URL and resolve paths before resource matching' do
    header 'Origin', 'http://localhost:3000'
    get '/public/a/..%2F..%2Fprivate/stuff'
    _(last_response).wont_render_cors_success
  end

  describe 'with upstream Vary headers' do
    let(:app) { load_app('test', { proxy: true }) }

    it 'should add to them' do
      successful_cors_request '/vary_test'
      _(last_response.headers['Vary']).must_equal 'Origin, User-Agent, Host'
    end
  end

  it 'should add Vary header if Access-Control-Allow-Origin header was added and if it is specific' do
    successful_cors_request '/', origin: 'http://192.168.0.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://192.168.0.3:8080'
    _(last_response.headers['Vary']).wont_be_nil
  end

  it 'should add Vary header even if Access-Control-Allow-Origin header was added and it is generic (*)' do
    successful_cors_request '/public_without_credentials', origin: 'http://192.168.1.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should support multi allow configurations for the same resource' do
    successful_cors_request '/multi-allow-config', origin: 'http://mucho-grande.com'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://mucho-grande.com'
    _(last_response.headers['Vary']).must_equal 'Origin'

    successful_cors_request '/multi-allow-config', origin: 'http://192.168.1.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should not return CORS headers on OPTIONS request if Access-Control-Allow-Origin is not present' do
    options '/get-only'
    _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
  end

  it 'should not apply CORS headers if it does not match conditional on resource' do
    header 'Origin', 'http://192.168.0.1:1234'
    get '/conditional'
    _(last_response).wont_render_cors_success
  end

  it 'should apply CORS headers if it does match conditional on resource' do
    header 'X-OK', '1'
    successful_cors_request '/conditional', origin: 'http://192.168.0.1:1234'
  end

  it 'should not allow everything if Origin is configured as blank string' do
    cors_request '/blank-origin', origin: 'http://example.net'
    _(last_response).wont_render_cors_success
  end

  it 'should not allow credentials for public resources' do
    successful_cors_request '/public'
    _(last_response.headers['Access-Control-Allow-Credentials']).must_be_nil
  end

  describe 'logging' do
    it 'should not log debug messages if debug option is false' do
      app = mock
      app.stubs(:call).returns(200, {}, [''])

      logger = mock
      logger.expects(:debug).never

      cors = Rack::Cors.new(app, debug: false, logger: logger) {}
      cors.send(:debug, {}, 'testing')
    end

    it 'should log debug messages if debug option is true' do
      app = mock
      app.stubs(:call).returns(200, {}, [''])

      logger = mock
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true, logger: logger) {}
      cors.send(:debug, {}, 'testing')
    end

    it 'should use rack.logger if available' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      logger.expects(:debug).at_least_once

      cors = Rack::Cors.new(app, debug: true) {}
      cors.call({ 'rack.logger' => logger, 'HTTP_ORIGIN' => 'test.com' })
    end

    it 'should use logger proc' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true, logger: proc { logger }) {}
      cors.call({ 'HTTP_ORIGIN' => 'test.com' })
    end

    describe 'with Rails setup' do
      after do
        ::Rails.logger = nil if defined?(::Rails)
      end

      it 'should use Rails.logger if available' do
        app = mock
        app.stubs(:call).returns([200, {}, ['']])

        logger = mock
        logger.expects(:debug)

        ::Rails = OpenStruct.new(logger: logger)

        cors = Rack::Cors.new(app, debug: true) {}
        cors.call({ 'HTTP_ORIGIN' => 'test.com' })
      end
    end

    it 'should use Logger if none is set' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      Logger.expects(:new).returns(logger)
      logger.expects(:tap).returns(logger)
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true) {}
      cors.call({ 'HTTP_ORIGIN' => 'test.com' })
    end
  end

  describe 'preflight requests' do
    it 'should fail if origin is invalid' do
      preflight_request('http://allyourdataarebelongtous.com', '/')
      _(last_response).wont_render_cors_success
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should fail if Access-Control-Request-Method is not allowed' do
      preflight_request('http://localhost:3000', '/get-only', method: :post)
      _(last_response).wont_render_cors_success
      _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_METHOD
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should fail if header is not allowed' do
      preflight_request('http://localhost:3000', '/single_header', headers: 'Fooey')
      _(last_response).wont_render_cors_success
      _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_HEADER
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should allow any header if headers = :any' do
      preflight_request('http://localhost:3000', '/', headers: 'Fooey')
      _(last_response).must_render_cors_success
    end

    it 'should allow any method if methods = :any' do
      preflight_request('http://localhost:3000', '/', methods: :any)
      _(last_response).must_render_cors_success
    end

    it 'allows PATCH method' do
      preflight_request('http://localhost:3000', '/', methods: [:patch])
      _(last_response).must_render_cors_success
    end

    it 'should allow header case insensitive match' do
      preflight_request('http://localhost:3000', '/single_header', headers: 'X-Domain-Token')
      _(last_response).must_render_cors_success
    end

    it 'should allow multiple headers match' do
      # Webkit style
      preflight_request('http://localhost:3000', '/two_headers', headers: 'X-Requested-With, X-Domain-Token')
      _(last_response).must_render_cors_success

      # Gecko style
      preflight_request('http://localhost:3000', '/two_headers', headers: 'x-requested-with,x-domain-token')
      _(last_response).must_render_cors_success
    end

    it "should allow '*' origins to allow any origin" do
      preflight_request('http://locohost:3000', '/public')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    end

    it "should allow resource paths containing '$' char" do
      preflight_request('http://localhost:3000', '/$batch', method: :post)
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
      _(last_response.headers['Access-Control-Allow-Methods']).must_equal 'POST'
    end

    it "should allow '/<path>/' resource if match pattern is /<path>/*" do
      preflight_request('http://localhost:3000', '/wildcard/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
    end

    it "should allow '/<path>' resource if match pattern is /<path>/*" do
      preflight_request('http://localhost:3000', '/wildcard')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
    end

    it "should allow '*' origin to allow any origin, and set '*' if no credentials required" do
      preflight_request('http://locohost:3000', '/public_without_credentials')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    end

    it 'should return "file://" as header with "file://" as origin' do
      preflight_request('file://', '/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'file://'
    end

    it 'supports custom protocols in origin' do
      preflight_request('custom-protocol://abcdefg', '/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'custom-protocol://abcdefg'
    end

    describe '' do
      let(:app) do
        test = self
        Rack::Builder.new do
          use CaptureResult, holder: test
          use Rack::Cors, debug: true, logger: Logger.new(StringIO.new) do
            allow do
              origins '*'
              resource '/', methods: :post
            end
          end
          map('/') do
            run ->(_env) { [500, {}, ['FAIL!']] }
          end
        end
      end

      it 'should not send failed preflight requests thru the app' do
        preflight_request('http://localhost', '/', method: :unsupported)
        _(last_response).wont_render_cors_success
        _(last_response.status).must_equal 200
        _(cors_result).must_be :preflight
        _(cors_result).wont_be :hit
        _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_METHOD
      end
    end
  end

  describe 'with insecure configuration' do
    let(:app) { load_app('insecure') }

    it 'should raise an error' do
      _(proc { cors_request '/public' }).must_raise Rack::Cors::Resource::CorsMisconfigurationError
    end
  end

  describe 'with non HTTP config' do
    let(:app) { load_app('non_http') }

    it 'should support non http/https origins' do
      successful_cors_request '/public', origin: 'content://com.company.app'
    end
  end

  describe 'Rack::Lint' do
    def app
      @app ||= Rack::Builder.new do
        use Rack::Cors
        use Rack::Lint
        run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
      end
    end

    it 'is lint-compliant with non-CORS request' do
      get '/'
      _(last_response.status).must_equal 200
    end
  end

  describe 'with app overriding CORS header' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors, debug: true, logger: Logger.new(StringIO.new) do
          allow do
            origins '*'
            resource '/'
          end
        end
        map('/') do
          run ->(_env) { [200, { 'Access-Control-Allow-Origin' => 'http://foo.net' }, ['success']] }
        end
      end
    end

    it 'should return app header' do
      successful_cors_request origin: 'http://example.net'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://foo.net'
    end

    it 'should return original headers if in debug' do
      successful_cors_request origin: 'http://example.net'
      _(last_response.headers['X-Rack-CORS-Original-Access-Control-Allow-Origin']).must_equal '*'
    end
  end

  describe 'with headers set to nil' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors do
          allow do
            origins '*'
            resource '/', headers: nil
          end
        end
        map('/') do
          run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
        end
      end
    end

    it 'should succeed with CORS simple headers' do
      preflight_request('http://localhost:3000', '/', headers: 'Accept')
      _(last_response).must_render_cors_success
    end
  end

  describe 'with custom allowed headers' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors do
          allow do
            origins '*'
            resource '/', headers: []
          end
        end
        map('/') do
          run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
        end
      end
    end

    it 'should succeed with CORS simple headers' do
      preflight_request('http://localhost:3000', '/', headers: 'Accept')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Accept-Language')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Content-Type')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Content-Language')
      _(last_response).must_render_cors_success
    end
  end

  describe 'shared path selection with a recording request guard' do
    attr_accessor :guard_log, :backend_log

    # Each manager is approved for exactly one mounted operation; the same
    # resources declarations serve both mounts.
    let(:grants) do
      {
        'read' => { paths: ['/read/items'], operation: 'GET' },
        'write' => { paths: ['/write/items'], operation: 'GET' }
      }
    end

    let(:app) do
      test = self
      self.guard_log = []
      self.backend_log = []
      approvals = grants
      guard = RecordingPathGuard.new(nil, log: self.guard_log, approvals: approvals)

      Rack::Builder.new do
        # CaptureResult is outermost so the env key survives even when the
        # guard rejects the request before reaching the backend.
        use CaptureResult, holder: test

        use Rack::Cors, path_selector: guard.as_selector do
          allow do
            origins 'https://allowed.example'
            resource '/read/items', methods: %i[get options]
            resource '/write/items', methods: %i[get post options]
          end

          allow do
            origins '*'
            resource '/public/items', methods: :get
          end
        end

        # The guard middleware runs after Rack::Cors and only forwards the
        # request when its own decision agrees with the selection CORS used.
        use RecordingPathGuard::Middleware, guard: guard

        map '/read' do
          run(lambda do |env|
            test.backend_log << [env['SCRIPT_NAME'], env['PATH_INFO'], env['REQUEST_METHOD']]
            [200, { 'content-type' => 'text/html', 'x-backend' => 'read' }, ['read']]
          end)
        end

        map '/write' do
          run(lambda do |env|
            test.backend_log << [env['SCRIPT_NAME'], env['PATH_INFO'], env['REQUEST_METHOD']]
            [200, { 'content-type' => 'text/html', 'x-backend' => 'write' }, ['write']]
          end)
        end

        map '/public' do
          run(lambda do |env|
            test.backend_log << [env['SCRIPT_NAME'], env['PATH_INFO'], env['REQUEST_METHOD']]
            [200, { 'content-type' => 'text/html', 'x-backend' => 'public' }, ['public']]
          end)
        end
      end
    end

    def current_approval
      guard_log.last
    end

    def selected_resource
      guard_log.last.selection.resource_path
    end

    def actual_path
      guard_log.last.selection.path
    end

    it 'selects each mount as its own actual resource for a legitimate preflight' do
      header 'X-Manager', 'read'
      preflight_request('https://allowed.example', '/read/items', method: :get)

      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'https://allowed.example'
      _(actual_path).must_equal '/read/items'
      _(selected_resource).must_equal '/read/items'
      _(current_approval.backend_called).must_equal false, 'a preflight must not enter the backend'

      header 'X-Manager', 'write'
      preflight_request('https://allowed.example', '/write/items', method: :post)
      _(last_response).must_render_cors_success
      _(actual_path).must_equal '/write/items'
      _(selected_resource).must_equal '/write/items'
      _(current_approval.backend_called).must_equal false
      _(backend_log).must_be_empty
    end

    it 'lets the approved manager reach only its own mount' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/read/items'

      _(last_response).must_render_cors_success
      _(actual_path).must_equal '/read/items'
      _(selected_resource).must_equal '/read/items'
      _(current_approval.backend_called).must_equal true
      _(backend_log.last).must_equal ['/read', '/items', 'GET']
      _(last_response.headers['X-Backend']).must_equal 'read'

      header 'X-Manager', 'write'
      header 'Origin', 'https://allowed.example'
      get '/write/items'
      _(last_response).must_render_cors_success
      _(actual_path).must_equal '/write/items'
      _(selected_resource).must_equal '/write/items'
      _(current_approval.backend_called).must_equal true
      _(backend_log.last).must_equal ['/write', '/items', 'GET']
      _(last_response.headers['X-Backend']).must_equal 'write'
    end

    it 'does not let the read manager reach the write mount even with a matching relative path' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/write/items'

      _(selected_resource).must_equal '/write/items'
      _(current_approval.approved).must_equal false
      _(current_approval.backend_called).must_equal false
      _(last_response.status).must_equal 403
      _(last_response.headers['X-Guard']).must_equal 'operation-not-approved'
      _(backend_log).must_be_empty
    end

    it 'keeps an undeclared ordinary route working without CORS headers' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/read/other'

      _(last_response).wont_render_cors_success
      _(actual_path).must_equal '/read/other'
      _(selected_resource).must_be_nil
      _(current_approval.approved).must_equal false
      _(current_approval.backend_called).must_equal true
      _(backend_log.last).must_equal ['/read', '/other', 'GET']
    end

    it 'does not let an unregistered origin through the guard' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://stranger.example'
      get '/read/items'

      _(last_response).wont_render_cors_success
      _(actual_path).must_equal '/read/items'
      _(current_approval.backend_called).must_equal false
      _(last_response.status).must_equal 403
    end

    it 'selects an unmounted route by its plain path' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/items'

      _(actual_path).must_equal '/items'
      _(selected_resource).must_be_nil
      _(current_approval.backend_called).must_equal true
      _(backend_log).must_be_empty
    end

    it 'publishes the same actual path Rack::Cors used for the resource decision' do
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/read/items'

      cors_selection = cors_result.path_selection
      _(cors_selection).wont_be_nil
      _(cors_selection.path).must_equal '/read/items'
      _(current_approval.selection.same_actual_resource?(cors_selection)).must_equal true
      _(cors_selection.resource.path).must_equal '/read/items'
    end

    it 'logs which resource was selected and whether the backend ran for each request' do
      header 'X-Manager', 'read'
      preflight_request('https://allowed.example', '/read/items', method: :get)
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/read/items'
      header 'X-Manager', 'read'
      header 'Origin', 'https://allowed.example'
      get '/read/other'

      summary = guard_log.map do |approval|
        [approval.manager, approval.operation, approval.selection.path, approval.selection.resource_path, approval.backend_called]
      end

      _(summary).must_equal [
        ['read', 'GET', '/read/items', '/read/items', false],
        ['read', 'GET', '/read/items', '/read/items', true],
        ['read', 'GET', '/read/other', nil, true]
      ]
      _(backend_log.length).must_equal 2
    end
  end

  protected

  def cors_request(*args)
    path = args.first.is_a?(String) ? args.first : '/'

    opts = { method: :get, origin: 'http://localhost:3000' }
    opts.merge! args.last if args.last.is_a?(Hash)

    header 'origin', opts[:origin]
    current_session.__send__ opts[:method], path, {}, test: self
  end

  def successful_cors_request(*args)
    cors_request(*args)
    _(last_response).must_render_cors_success
  end

  def preflight_request(origin, path, opts = {})
    header 'Origin', origin
    unless opts.key?(:method) && opts[:method].nil?
      header 'Access-Control-Request-Method', opts[:method] ? opts[:method].to_s.upcase : 'GET'
    end
    header 'Access-Control-Request-Headers', opts[:headers] if opts[:headers]
    options path
  end
end
