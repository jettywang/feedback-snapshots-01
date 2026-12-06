# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative 'helper'

require 'rack/response'
require 'rack/mock'
require 'json'

require_relative '../lib/rack/session/pool'

describe Rack::Session::Abstract::SessionHash do
  # In-memory backend that records every storage fetch (find_session) and
  # commit (write_session), so the tests can prove unrelated storage reads and
  # writes never happen.
  class RecordingPool < Rack::Session::Pool
    attr_reader :fetches, :commits, :committed_data

    def initialize(app, options = {}, store: nil)
      super(app, options)
      @pool = store if store
      reset!
    end

    def reset!
      @fetches = 0
      @commits = 0
      @committed_data = nil
    end

    def find_session(req, sid)
      @fetches += 1
      super
    end

    def write_session(req, sid, session, options)
      @commits += 1
      @committed_data = session
      super
    end
  end

  field_paths = [
    [:prefs, :theme],
    [:prefs, :locale],
    [:prefs, :notes],
    [:prefs, :empty],
    [:prefs, :deep, :missing],
    :other
  ]

  seed_app = lambda do |env|
    session = env["rack.session"]
    session["prefs"] = {
      "theme" => "dark",
      "locale" => "en",
      "notes" => "hello",
      "empty" => "",
      "internal" => "not-exposed",
      "deep" => { "present" => 1 }
    }
    session["other"] = "value"
    session["unrelated"] = "ignored"
    Rack::Response.new("seeded").to_a
  end

  # First request: take the excerpt, then mutate a different nested value of
  # the real session and mutate the excerpt itself.
  excerpt_app = lambda do |env|
    session = env["rack.session"]
    excerpt = session.excerpt

    # A formatting change applied to the independent excerpt:
    excerpt["prefs"]["theme"].upcase!
    excerpt["prefs"]["theme"] = "#{excerpt['prefs']['theme']}-formatted"

    # A partial write to a different nested value of the real session:
    session["prefs"]["internal"] = "changed"

    Rack::Response.new(JSON.dump(excerpt)).to_a
  end

  reader_app = lambda do |env|
    session = env["rack.session"]
    Rack::Response.new(JSON.dump(session.to_hash)).to_a
  end

  idle_app = lambda do |env|
    Rack::Response.new("idle").to_a
  end

  it "takes an isolated excerpt, commits the real nested write and re-reads it" do
    store = {}
    seed_pool = RecordingPool.new(seed_app, { fields: field_paths }, store: store)
    cookie = Rack::MockRequest.new(seed_pool).get("/")["Set-Cookie"]

    pool = RecordingPool.new(excerpt_app, { fields: field_paths }, store: store)
    request = Rack::MockRequest.new(pool)

    # The declared fields are knowable before any request touches the store.
    assert_equal field_paths.map { |path| Array(path) }, pool.field_paths

    # Request A: excerpt first, then a local nested write.
    response_a = request.get("/", "HTTP_COOKIE" => cookie)
    excerpt = JSON.parse(response_a.body)

    # Only the declared fields survive, including the empty string. The deep
    # missing route contributes nothing.
    assert_equal({
      "prefs" => {
        "theme" => "DARK-formatted",
        "locale" => "en",
        "notes" => "hello",
        "empty" => ""
      },
      "other" => "value"
    }, excerpt)

    # One fetch for the excerpt; the later write reuses the loaded session.
    assert_equal 1, pool.fetches

    # The formatting change never leaked back; the local nested write did.
    assert_equal 1, pool.commits
    prefs = pool.committed_data["prefs"]
    assert_equal "dark", prefs["theme"]
    assert_equal "changed", prefs["internal"]
    assert_equal "ignored", pool.committed_data["unrelated"]

    # Request B never looks at the session, so no extra fetch or commit.
    idle_pool = RecordingPool.new(idle_app, { fields: field_paths }, store: store)
    response_b = Rack::MockRequest.new(idle_pool).get("/", "HTTP_COOKIE" => cookie)
    assert_equal "idle", response_b.body
    assert_equal 0, idle_pool.fetches
    assert_equal 0, idle_pool.commits
    assert_nil response_b["Set-Cookie"]

    # Request C reads the committed values in a fresh request/backend.
    read_pool = RecordingPool.new(reader_app, { fields: field_paths }, store: store)
    response_c = Rack::MockRequest.new(read_pool).get("/", "HTTP_COOKIE" => cookie)
    data = JSON.parse(response_c.body)

    assert_equal 1, read_pool.fetches
    assert_equal "dark", data["prefs"]["theme"]
    assert_equal "changed", data["prefs"]["internal"]
    assert_equal "ignored", data["unrelated"]
  end

  it "does not fetch or commit when a request never touches the session" do
    store = {}
    seed_pool = RecordingPool.new(seed_app, {}, store: store)
    cookie = Rack::MockRequest.new(seed_pool).get("/")["Set-Cookie"]

    pool = RecordingPool.new(idle_app, { fields: field_paths }, store: store)
    response = Rack::MockRequest.new(pool).get("/", "HTTP_COOKIE" => cookie)

    assert_equal "idle", response.body
    assert_equal 0, pool.fetches
    assert_equal 0, pool.commits
    assert_nil response["Set-Cookie"]
  end
end
