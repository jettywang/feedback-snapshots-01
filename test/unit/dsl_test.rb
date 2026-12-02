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

  it 'should resolve expose from a proc per actual origin without sharing the list' do
    calls = []
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins 'https://a.example', 'https://b.example'
        resource '/diagnostics', expose: lambda { |origin, _env|
          calls << origin
          origin == 'https://a.example' ? ['X-Public-Diagnostic'] : %w[X-Public-Diagnostic X-Internal-Diagnostic]
        }
      end
    end
    resource = cors.send(:all_resources).first.resources.first

    env_a = { 'HTTP_ORIGIN' => 'https://a.example' }
    env_b = { 'HTTP_ORIGIN' => 'https://b.example' }

    _(resource.expose_header_value(env_a)).must_equal 'X-Public-Diagnostic'
    _(resource.expose_header_value(env_b)).must_equal 'X-Public-Diagnostic, X-Internal-Diagnostic'
    _(resource.expose_header_value(env_a)).must_equal 'X-Public-Diagnostic'
    _(calls).must_equal ['https://a.example', 'https://b.example', 'https://a.example']
    _(resource.expose_names(env_b)).must_equal ['X-Public-Diagnostic', 'X-Internal-Diagnostic']
  end

  it 'should accept a one-argument expose proc and an origin hash mapping' do
    cors = Rack::Cors.new(proc {}) do
      allow do
        origins 'https://a.example', 'https://b.example'
        resource '/by-proc', expose: ->(origin) { origin == 'https://a.example' ? 'X-Public' : nil }
        resource '/by-hash', expose: { 'https://a.example' => %w[X-Public X-Diagnostic] }
      end
    end
    resources = cors.send(:all_resources).first.resources
    by_proc = resources.find { |resource| resource.path == '/by-proc' }
    by_hash = resources.find { |resource| resource.path == '/by-hash' }

    _(by_proc.expose_header_value('HTTP_ORIGIN' => 'https://a.example')).must_equal 'X-Public'
    _(by_proc.expose_header_value('HTTP_ORIGIN' => 'https://b.example')).must_equal ''
    _(by_hash.expose_header_value('HTTP_ORIGIN' => 'https://a.example')).must_equal 'X-Public, X-Diagnostic'
    _(by_hash.expose_header_value('HTTP_ORIGIN' => 'https://missing.example')).must_equal ''
  end
end
