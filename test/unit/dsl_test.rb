# frozen_string_literal: true

require 'rubygems'
require 'minitest/autorun'
require 'rack/cors'

describe Rack::Cors, 'DSL' do
  it 'should support explicit config object dsl mode' do
    cors = Rack::Cors.new(proc {}) do |cfg|
      cfg.allow do |allow|
        allow.origins 'localhost:3000', '127.0.0.1:3000' do |source, env|
          source == 'http://10.10.10.10:3000' &&
            env['USER_AGENT'] == 'test-agent'
        end
        allow.resource '/get-only', methods: :get
        allow.resource '/', headers: :any
      end
    end
    resources = cors.send :all_resources

    _(resources.length).must_equal 1
    _(resources.first.allow_origin?('http://localhost:3000')).must_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3000', { 'USER_AGENT' => 'test-agent' })).must_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3001', { 'USER_AGENT' => 'test-agent' })).wont_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3000', { 'USER_AGENT' => 'other-agent' })).wont_equal true
  end

  it 'should support implicit config object dsl mode' do
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins 'localhost:3000', '127.0.0.1:3000' do |source, env|
          source == 'http://10.10.10.10:3000' &&
            env['USER_AGENT'] == 'test-agent'
        end
        resource '/get-only', methods: :get
        resource '/', headers: :any
      end
    end
    resources = cors.send :all_resources

    _(resources.length).must_equal 1
    _(resources.first.allow_origin?('http://localhost:3000')).must_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3000', { 'USER_AGENT' => 'test-agent' })).must_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3001', { 'USER_AGENT' => 'test-agent' })).wont_equal true
    _(resources.first.allow_origin?('http://10.10.10.10:3000', { 'USER_AGENT' => 'other-agent' })).wont_equal true
  end

  it 'should support "file://" origin' do
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins 'file://'
        resource '/', headers: :any
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('file://')).must_equal true
  end

  it 'should default credentials option to false' do
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins 'example.net'
        resource '/', headers: :any
      end
    end
    resources = cors.send :all_resources
    _(resources.first.resources.first.credentials).must_equal false
  end

  it 'should pass the business method as an optional third origin argument' do
    seen = []
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins do |source, env, request_method|
          seen << [source, env, request_method]
          source == 'http://example.test' && request_method == 'POST'
        end
        resource '/', methods: :post
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('http://example.test', { 'REQUEST_METHOD' => 'POST' })).must_equal true
    _(seen.last[2]).must_equal 'POST'
  end

  it 'should use the declared preflight method while leaving the env method intact' do
    seen = []
    env = {
      'REQUEST_METHOD' => 'OPTIONS',
      'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => 'POST'
    }
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins do |source, _env, request_method|
          seen << request_method
          source == 'http://example.test'
        end
        resource '/', methods: :post
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('http://example.test', env)).must_equal true
    _(seen.last).must_equal 'POST'
    _(env['REQUEST_METHOD']).must_equal 'OPTIONS'
  end

  it 'should keep evaluating a plain OPTIONS request as OPTIONS' do
    seen = []
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins do |source, _env, request_method|
          seen << request_method
          source == 'http://example.test'
        end
        resource '/', methods: :options
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('http://example.test', { 'REQUEST_METHOD' => 'OPTIONS' })).must_equal true
    _(seen.last).must_equal 'OPTIONS'
  end

  it 'should keep supporting origin blocks that only take the source' do
    seen = []
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins { |source| seen << source; source == 'http://example.test' }
        resource '/'
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('http://example.test', { 'REQUEST_METHOD' => 'GET' })).must_equal true
    _(seen.last).must_equal 'http://example.test'
  end

  it 'should accept an explicit request method override' do
    seen = []
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins do |source, _env, request_method|
          seen << request_method
          source == 'http://example.test'
        end
        resource '/'
      end
    end
    resources = cors.send :all_resources

    _(resources.first.allow_origin?('http://example.test', {}, 'GET')).must_equal true
    _(seen.last).must_equal 'GET'
  end
end
