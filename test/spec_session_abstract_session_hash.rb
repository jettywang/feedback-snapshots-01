# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2022-2023, by Samuel Williams.

require_relative 'helper'
require 'rack/request'

require_relative '../lib/rack/session/abstract/id'

describe Rack::Session::Abstract::SessionHash do
  attr_reader :hash

  def setup
    super
    store = Class.new do
      def load_session(req)
        ["id", { foo: :bar, baz: :qux, x: { y: 1 } }]
      end
      def session_exists?(req)
        true
      end
    end
    @class = Rack::Session::Abstract::SessionHash
    @hash = @class.new(store.new, nil)
  end

  it ".find finds entry in request" do
    assert_equal({}, @class.find(Rack::Request.new('rack.session' => {})))
  end

  it ".set sets session in request" do
    req = Rack::Request.new({})
    @class.set(req, {})
    req.env['rack.session'].must_equal({})
  end

  it ".set_options sets session options in request" do
    req = Rack::Request.new({})
    h = {}
    @class.set_options(req, h)
    opts = req.env['rack.session.options']
    opts.must_equal(h)
    opts.wont_be_same_as(h)
  end

  it "#keys returns keys" do
    assert_equal ["foo", "baz", "x"], hash.keys
  end

  it "#values returns values" do
    assert_equal [:bar, :qux, { y: 1 }], hash.values
  end

  it "#dig operates like Hash#dig" do
    assert_equal({ y: 1 }, hash.dig("x"))
    assert_equal(1, hash.dig(:x, :y))
    assert_nil(hash.dig(:z))
    assert_nil(hash.dig(:x, :z))
    lambda { hash.dig(:x, :y, :z) }.must_raise TypeError
    lambda { hash.dig }.must_raise ArgumentError
  end

  it "#each iterates over entries" do
    a = []
    @hash.each do |k, v|
      a << [k, v]
    end
    a.must_equal [["foo", :bar], ["baz", :qux], ["x", { y: 1 }]]
  end

  it "#has_key returns whether the key is in the hash" do
    assert_equal true, hash.has_key?("foo")
    assert_equal true, hash.has_key?(:foo)
    assert_equal false, hash.has_key?("food")
    assert_equal false, hash.has_key?(:food)
  end

  it "#replace replaces hash" do
    hash.replace({ bar: "foo" })
    assert_equal "foo", hash["bar"]
  end

  describe "#fetch" do
    it "returns value for a matching key" do
      assert_equal :bar, hash.fetch(:foo)
    end

    it "works with a default value" do
      assert_equal :default, hash.fetch(:unknown, :default)
    end

    it "works with a block" do
      assert_equal :default, hash.fetch(:unknown) { :default }
    end

    it "it raises when fetching unknown keys without defaults" do
      lambda { hash.fetch(:unknown) }.must_raise KeyError
    end
  end

  it "#stringify_keys returns hash or session hash with keys stringified" do
    assert_equal({ "foo" => :bar, "baz" => :qux, "x" => { y: 1 } }, hash.send(:stringify_keys, hash).to_h)
  end

  describe "#field_paths" do
    it "returns an empty array when the store declares no paths" do
      assert_equal [], hash.field_paths
      assert_equal false, hash.loaded?
    end

    it "exposes the paths declared by the store without loading the session" do
      store = Class.new do
        def field_paths
          [[:prefs, :theme], [:prefs, :locale]]
        end
        def load_session(req)
          ["id", {}]
        end
        def session_exists?(req)
          true
        end
      end
      session = @class.new(store.new, nil)

      assert_equal [[:prefs, :theme], [:prefs, :locale]], session.field_paths
      assert_equal false, session.loaded?
    end
  end

  describe "#excerpt" do
    it "builds a nested excerpt for the configured field paths" do
      store = Class.new do
        def field_paths
          [[:prefs, :theme], [:prefs, :locale]]
        end
        def load_session(req)
          ["id", { prefs: { theme: "dark", locale: "en", secret: "x" } }]
        end
        def session_exists?(req)
          true
        end
      end
      session = @class.new(store.new, nil)

      assert_equal({ "prefs" => { "theme" => "dark", "locale" => "en" } }, session.excerpt)
    end

    it "accepts explicit paths that override the configured paths" do
      assert_equal({ "x" => { "y" => 1 } }, hash.excerpt([:x, :y]))
      assert_equal({ "foo" => :bar }, hash.excerpt(:foo))
    end

    it "keeps false values but omits present nil and missing fields" do
      store = Class.new do
        def load_session(req)
          ["id", { note: nil, flag: false, nested: { blank: nil } }]
        end
        def session_exists?(req)
          true
        end
      end
      session = @class.new(store.new, nil)

      result = session.excerpt(:note, :flag, [:nested, :blank], [:nested, :flag])

      assert_equal({ "flag" => false }, result)
      refute_includes result, "note"
      refute_includes result, "nested"
    end

    it "omits fields that are missing at any depth without raising" do
      assert_equal({}, hash.excerpt(:missing, [:x, :z, :deep], [:absent, :key]))
    end

    it "loads the session only once" do
      loads = 0
      store = Object.new
      def store.session_exists?(req); true; end
      store.define_singleton_method(:load_session) do |req|
        @loads = (@loads || 0) + 1
        ["id", { prefs: { theme: "dark", locale: "en" } }]
      end
      store.define_singleton_method(:loads) { @loads || 0 }

      session = @class.new(store, nil)
      session.excerpt([:prefs, :theme], [:prefs, :locale])
      session.excerpt([:prefs, :theme])

      assert_equal 1, store.loads
    end

    it "does not share nested objects with the session" do
      result = hash.excerpt([:x, :y])
      result["x"]["y"] = 999
      result["x"]["formatted"] = "mutated"

      assert_equal({ y: 1 }, hash["x"])
    end

    it "does not duplicate a string mutation back into the session" do
      store = Class.new do
        def load_session(req)
          ["id", { name: "original" }]
        end
        def session_exists?(req)
          true
        end
      end
      session = @class.new(store.new, nil)

      result = session.excerpt(:name)
      result["name"].upcase!

      assert_equal "original", session["name"]
    end

    it "returns an empty hash without loading when there are no paths" do
      assert_equal({}, hash.excerpt)
    end
  end
end
