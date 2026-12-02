# frozen_string_literal: true

require 'minitest/autorun'
require 'rack'
require 'rack/cors'

describe Rack::Cors::PathSelection do
  def env(script_name, path_info)
    { 'SCRIPT_NAME' => script_name, 'PATH_INFO' => path_info }
  end

  it 'uses PATH_INFO alone for an unmounted route' do
    selection = Rack::Cors::PathSelection.for(env('', '/items'))

    _(selection.path).must_equal '/items'
    _(selection.match_path).must_equal '/items'
    _(selection.script_name).must_equal ''
    _(selection.mounted?).must_equal false
    _(selection.valid?).must_equal true
  end

  it 'combines the mount prefix for the actual path but keeps PATH_INFO for rules' do
    inside_mount = Rack::Cors::PathSelection.for(env('/a', '/items'))

    _(inside_mount.path).must_equal '/a/items'
    _(inside_mount.match_path).must_equal '/items'
    _(inside_mount.mounted?).must_equal true
  end

  it 'agrees on the actual resource across middleware positions' do
    outside_mount = Rack::Cors::PathSelection.for(env('', '/a/items'))
    inside_mount = Rack::Cors::PathSelection.for(env('/a', '/items'))

    _(outside_mount.path).must_equal inside_mount.path
    _(outside_mount.same_actual_resource?(inside_mount)).must_equal true
  end

  it 'separates the same relative path under different mounts' do
    a = Rack::Cors::PathSelection.for(env('/a', '/items'))
    b = Rack::Cors::PathSelection.for(env('/b', '/items'))

    _(a.same_actual_resource?(b)).must_equal false
  end

  it 'resolves the resource with the supplied rules block' do
    resource = Object.new
    def resource.path
      '/items'
    end

    selection = Rack::Cors::PathSelection.for(env('/a', '/items')) do |candidate|
      candidate.match_path == '/items' ? resource : nil
    end

    _(selection.matched?).must_equal true
    _(selection.resource).must_equal resource
    _(selection.resource_path).must_equal '/items'
    _(selection.description).must_equal 'path="/a/items" match="/items" resource="/items"'
  end

  it 'marks an invalid path as unusable' do
    selection = Rack::Cors::PathSelection.for(env('', "/items\0"))

    _(selection.valid?).must_equal false
    _(selection.same_actual_resource?(Rack::Cors::PathSelection.for(env('', '/items')))).must_equal false
  end
end

describe Rack::Cors, 'path_selector option' do
  it 'uses a custom selector to resolve the actual resource' do
    seen = []
    selector = lambda do |env|
      seen << [env['SCRIPT_NAME'], env['PATH_INFO']]
      Rack::Cors::PathSelection.for(env) { |selection| selection.match_path }
    end

    cors = Rack::Cors.new(->(_env) { [200, {}, []] }, path_selector: selector) do
      allow do
        origins '*'
        resource '/items'
      end
    end

    cors.call('SCRIPT_NAME' => '/a', 'PATH_INFO' => '/items', 'HTTP_ORIGIN' => '*', 'REQUEST_METHOD' => 'GET')

    _(seen).must_equal [['/a', '/items']]
    _(cors.path_selection('SCRIPT_NAME' => '/a', 'PATH_INFO' => '/items').path).must_equal '/a/items'
  end

  it 'rejects a selector that does not return a PathSelection' do
    cors = Rack::Cors.new(->(_env) { [200, {}, []] }, path_selector: ->(_env) { 'not a selection' }) do
      allow do
        origins '*'
        resource '/items'
      end
    end

    _(proc { cors.call('PATH_INFO' => '/items', 'REQUEST_METHOD' => 'GET') }).must_raise TypeError
  end
end
