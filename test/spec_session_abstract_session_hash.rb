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

  describe "managed fields" do
    def managed_store(fields, data)
      store = Class.new do
        define_method(:managed_fields) { fields }
        define_method(:load_session) { |_req| ["sid", data.dup] }
        define_method(:session_exists?) { |_req| true }
        define_method(:extract_session_id) { |_req| "sid" }
        define_method(:delete_session) { |*_| fail "not expected" }
        define_method(:write_session) { |*_| fail "not expected" }
      end.new
    end

    it "reads one logical key through either spelling" do
      store = managed_store(%w[role], { "role" => "member" })
      hash = @class.new(store, nil)
      assert_equal "member", hash[:role]
      assert_equal "member", hash["role"]
      assert_equal true, hash.key?(:role)
      assert_equal true, hash.key?("role")
      assert_equal "member", hash.fetch(:role)
    end

    it "refuses ordinary writes, merges, replaces and deletes for managed keys" do
      store = managed_store(%w[role], { "role" => "member", "theme" => "light" })
      hash = @class.new(store, nil)
      hash[:role] = "admin"
      hash.store("role", "admin")
      hash.update(role: "admin", theme: "dark")
      hash.merge!("role" => "admin")
      hash.replace("role" => "admin", "theme" => "solarized")
      assert_nil hash.delete(:role)
      assert_nil hash.delete("role")

      assert_equal "member", hash[:role]
      assert_equal({ "theme" => "solarized", "role" => "member" }, hash.to_hash)
    end

    it "persists nil through the privileged entry point but not through ordinary writes" do
      store = managed_store(%w[role], { "role" => "member" })
      hash = @class.new(store, nil)
      hash[:role] = nil
      assert_equal "member", hash[:role]

      hash.managed_write(:role, nil)
      assert_nil hash[:role]
      assert_equal true, hash.to_hash.key?("role")
      assert_nil hash.to_hash["role"]
    end

    it "accepts a bulk merge with mixed managed and ordinary keys" do
      store = managed_store(%w[role], { "role" => "member", "theme" => "light" })
      hash = @class.new(store, nil)
      hash.managed_update(role: "admin", "theme" => "dark")
      assert_equal({ "theme" => "dark", "role" => "admin" }, hash.to_hash)
    end

    it "deletes a managed key only through the privileged entry point" do
      store = managed_store(%w[role], { "role" => "member" })
      hash = @class.new(store, nil)
      hash.delete("role")
      assert_equal "member", hash[:role]
      hash.managed_delete(:role)
      assert_nil hash[:role]
      assert_equal false, hash.key?("role")
    end

    it "treats the session id as managed even when no fields are configured" do
      store = Class.new do
        define_method(:load_session) { |_req| ["sid", { "theme" => "light" }] }
        define_method(:session_exists?) { |_req| true }
        define_method(:extract_session_id) { |_req| "sid" }
      end.new
      hash = @class.new(store, nil)
      hash[:session_id] = "attacker"
      hash["session_id"] = "attacker"
      hash.update("session_id" => "attacker")
      hash.replace("session_id" => "attacker", "theme" => "dark")
      assert_equal false, hash.to_hash.key?("session_id")
      assert_equal({ "theme" => "dark" }, hash.to_hash)
    end
  end
end
