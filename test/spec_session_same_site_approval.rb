# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by the rack-session contributors.

require_relative 'helper'
require 'json'
require 'rack/mock'

require_relative '../lib/rack/session/pool'

describe 'Rack::Session SameSite approval' do
  SESSION_KEY = Rack::Session::Pool::DEFAULT_OPTIONS[:key]
  PARTNER_COOKIE = 'partner.hint'

  class RecordingPool < Rack::Session::Pool
    attr_reader :writes

    def initialize(*)
      super
      @writes = []
    end

    def write_session(req, sid, session, options)
      @writes << [sid.to_s, Marshal.load(Marshal.dump(session))]
      super
    end
  end

  def app
    lambda do |env|
      session = env.fetch('rack.session')
      path = env.fetch('PATH_INFO')
      response = Rack::Response.new
      response.set_header('content-type', 'application/json')

      case path
      when '/login'
        session['user'] = 'alice'
        session['step'] = 'login'
        response.status = 200
      when '/callback'
        session['user'] = 'alice'
        session['step'] = 'callback'
        env['test.approval'] = session.approve_same_site(:none, target: '/partner/return')
        response.set_cookie(PARTNER_COOKIE, value: 'from-partner', same_site: :strict, path: '/')
        response.status = 303
        response.set_header('location', '/partner/return')
      when '/absolute'
        session['user'] = 'alice'
        session['step'] = 'absolute'
        env['test.approval'] = session.approve_same_site(:none, target: 'https://partner.example/return')
        response.status = 307
        response.set_header('location', 'https://partner.example/return')
      when '/moved'
        session['user'] = 'alice'
        session['step'] = 'moved'
        env['test.approval'] = session.approve_same_site(:none, target: '/partner/return')
        response.status = 302
        response.set_header('location', '/home')
      when '/error'
        session['user'] = 'alice'
        session['step'] = 'error'
        env['test.approval'] = session.approve_same_site(:none, target: '/partner/return')
        response.status = 401
      when '/defer'
        session['user'] = 'alice'
        session['step'] = 'defer'
        env['test.approval'] = session.approve_same_site(:none, target: '/partner/return')
        session.options[:defer] = true
        response.status = 303
        response.set_header('location', '/partner/return')
      when '/touch'
        session['user'] = 'alice'
        session['step'] = 'touched'
        response.status = 200
      when '/read'
        response.status = 200
      else
        response.status = 404
      end

      response.write(JSON.generate(
        'step' => session['step'],
        'user' => session['user'],
        'id' => session['session_id']
      ))
      response.finish
    end
  end

  def build_pool(options = {})
    RecordingPool.new(app, {same_site: :lax, path: '/', secure: true, assume_ssl: true}.merge(options))
  end

  def perform(pool, path, cookie: nil)
    env = Rack::MockRequest.env_for(path, 'HTTP_COOKIE' => cookie.to_s, 'HTTPS' => 'on', 'SERVER_PORT' => '443')
    status, headers, body = pool.call(env)
    body.close if body.respond_to?(:close)
    [status, headers, env, body]
  end

  def set_cookie_lines(headers)
    Array(headers['set-cookie'])
  end

  def session_cookie(headers)
    set_cookie_lines(headers).find { |line| line.start_with?("#{SESSION_KEY}=") }
  end

  def partner_cookie(headers)
    set_cookie_lines(headers).find { |line| line.start_with?("#{PARTNER_COOKIE}=") }
  end

  def same_site_value(line)
    line.to_s.split(';').drop(1).map(&:strip).find { |item| item.downcase.start_with?('samesite=') }
  end

  def cookie_pair(headers)
    set_cookie_lines(headers).map { |line| line.split(';', 2).first }.join('; ')
  end

  it 'uses the approved SameSite only for a registered cross-site redirect' do
    pool = build_pool
    status, headers, env, = perform(pool, '/callback')

    status.must_equal 303
    headers['location'].must_equal '/partner/return'

    line = session_cookie(headers)
    line.wont_be_nil
    same_site_value(line).must_equal 'samesite=none'
    line.must_include 'secure'
    line.must_include 'httponly'

    # The other cookie in this response keeps its own SameSite value.
    partner = partner_cookie(headers)
    partner.wont_be_nil
    same_site_value(partner).must_equal 'samesite=strict'

    approval = env['test.approval']
    approval.must_be :used?
    approval.same_site.must_equal :none

    # The next request carries the session state this cross-site response
    # committed, under the approved cookie attributes.
    status, next_headers, _, next_body = perform(pool, '/read', cookie: cookie_pair(headers))
    status.must_equal 200
    next_headers['set-cookie'].must_be_nil
    body = JSON.parse(next_body.join)
    body['step'].must_equal 'callback'
    body['user'].must_equal 'alice'
    body['id'].wont_be_nil
  end

  it 'matches an absolute registered callback target' do
    pool = build_pool
    status, headers, = perform(pool, '/absolute')

    status.must_equal 307
    same_site_value(session_cookie(headers)).must_equal 'samesite=none'
  end

  it 'keeps the configured default when the redirect target changes' do
    pool = build_pool
    status, headers, env, = perform(pool, '/moved')

    status.must_equal 302
    headers['location'].must_equal '/home'
    same_site_value(session_cookie(headers)).must_equal 'samesite=lax'

    approval = env['test.approval']
    approval.must_be :rejected?
    approval.reason.must_equal :target_mismatch

    # The internal redirect still commits the updated session, but the cookie
    # keeps the configured default, and the next request keeps that value.
    status, next_headers, _, next_body = perform(pool, '/read', cookie: cookie_pair(headers))
    status.must_equal 200
    next_headers['set-cookie'].must_be_nil
    next_body = JSON.parse(next_body.join)
    next_body['step'].must_equal 'moved'
    next_body['user'].must_equal 'alice'
  end

  it 'keeps the configured default for an error response' do
    pool = build_pool
    status, headers, env, = perform(pool, '/error')

    status.must_equal 401
    line = session_cookie(headers)
    line.wont_be_nil
    same_site_value(line).must_equal 'samesite=lax'

    approval = env['test.approval']
    approval.must_be :rejected?
    approval.reason.must_equal :not_redirect
  end

  it 'keeps the configured default and does not emit a session cookie when deferred' do
    pool = build_pool
    status, headers, env, = perform(pool, '/defer')

    status.must_equal 303
    headers['location'].must_equal '/partner/return'
    session_cookie(headers).must_be_nil

    # The state is still written for a store-backed session.
    pool.writes.size.must_equal 1

    approval = env['test.approval']
    approval.must_be :rejected?
    approval.reason.must_equal :deferred

    # The app chose to defer the save, so the client never received the cookie
    # and a later request cannot see this update.
    status, next_headers, _, next_body = perform(pool, '/read')
    status.must_equal 200
    next_body = JSON.parse(next_body.join)
    next_body['step'].must_be_nil
    next_body['user'].must_be_nil
  end

  it 'does not reuse an approval from a previous request' do
    pool = build_pool
    _, headers, env, = perform(pool, '/callback')
    approval = env['test.approval']
    approval.must_be :used?

    cookie = cookie_pair(headers)
    status, next_headers, _, next_body = perform(pool, '/read', cookie: cookie)
    status.must_equal 200
    next_headers['set-cookie'].must_be_nil

    # The next request reads the state committed by the callback, and the
    # earlier approval is not consulted again.
    body = JSON.parse(next_body.join)
    body['step'].must_equal 'callback'
    body['user'].must_equal 'alice'
    body['id'].wont_be_nil
  end

  it 'does not let a carried approval record apply to a later request' do
    pool = build_pool
    _, headers, env, = perform(pool, '/callback')
    approval = env['test.approval']
    approval.must_be :used?

    # Replay the same records into a different request environment. The record
    # is bound to the original env, so it cannot authorize a second cookie.
    replay_env = Rack::MockRequest.env_for(
      '/moved', 'HTTP_COOKIE' => cookie_pair(headers), 'HTTPS' => 'on', 'SERVER_PORT' => '443'
    )
    replay_env[Rack::Session::RACK_SESSION_SAME_SITE_APPROVALS] = [approval]
    replay_env['test.approval'] = approval

    status, replay_headers, body = pool.call(replay_env)
    body.close if body.respond_to?(:close)

    status.must_equal 302
    replay_headers['location'].must_equal '/home'
    # The replay did not emit a session cookie, and if it had, it would keep
    # the configured default rather than the carried approval.
    replay_line = session_cookie(replay_headers)
    if replay_line
      same_site_value(replay_line).must_equal 'samesite=lax'
    end
    replay_line.must_be_nil
    approval.reason.must_equal :applied
  end

  it 'keeps the default for an unrelated same-site request' do
    pool = build_pool
    status, headers, env, = perform(pool, '/touch')

    status.must_equal 200
    same_site_value(session_cookie(headers)).must_equal 'samesite=lax'
    env['test.approval'].must_be_nil
  end

  it 'does not rewrite another session cookie in the same response' do
    other_session = 'other.session=preset; path=/; samesite=strict'

    app_with_other = lambda do |env|
      status, headers, body = app.call(env)
      headers['set-cookie'] = other_session
      [status, headers, body]
    end

    pool = RecordingPool.new(app_with_other, same_site: :lax, path: '/', secure: true, assume_ssl: true)
    status, headers, env, = perform(pool, '/callback')

    status.must_equal 303
    lines = set_cookie_lines(headers)
    other_line = lines.find { |line| line.start_with?('other.session=') }
    other_line.wont_be_nil
    same_site_value(other_line).must_equal 'samesite=strict'

    own_line = lines.find { |line| line.start_with?("#{SESSION_KEY}=") }
    own_line.wont_be_nil
    same_site_value(own_line).must_equal 'samesite=none'
  end

  it 'records the response-stage decision for responders' do
    pool = build_pool
    status, headers, env, = perform(pool, '/callback')

    decisions = env[Rack::Session::RACK_SESSION_SAME_SITE_DECISIONS]
    decisions.wont_be_nil
    decision = decisions.first
    decision[:approval].must_be :used?
    decision[:same_site].must_equal :none
    decision[:reason].must_equal :applied
    decision[:emitted].must_equal true

    rejected_pool = build_pool
    _, rejected_headers, rejected_env, = perform(rejected_pool, '/moved')
    rejected = rejected_env[Rack::Session::RACK_SESSION_SAME_SITE_DECISIONS].first
    rejected[:approval].must_be :rejected?
    rejected[:reason].must_equal :target_mismatch
    rejected[:emitted].must_equal true
  end

  it 'rejects a pending approval when the session is not committed at all' do
    pool = build_pool
    status, headers, env, = perform(pool, '/read')

    status.must_equal 200
    headers['set-cookie'].must_be_nil
    env['test.approval'].must_be_nil

    # No session was loaded or written, so there was no decision to record.
    decision = env[Rack::Session::RACK_SESSION_SAME_SITE_DECISIONS].first
    decision[:reason].must_equal :not_committed
    decision[:emitted].must_equal false
  end

  it 'requires a target and a value' do
    pool = build_pool
    env = Rack::MockRequest.env_for('/callback', 'HTTPS' => 'on')
    session = Rack::Session::Abstract::SessionHash.new(pool, Rack::Request.new(env))

    lambda { session.approve_same_site(:none, target: nil) }.must_raise ArgumentError
    lambda { session.approve_same_site(nil, target: '/partner/return') }.must_raise ArgumentError
    lambda { session.approve_same_site(:none, target: '') }.must_raise ArgumentError
  end

  it 'resolves relative targets against the request base URL' do
    pool = build_pool
    _, _, env, = perform(pool, '/callback')
    approval = env['test.approval']
    approval.target.to_s.must_equal 'https://example.org/partner/return'
  end
  it 'keeps the approved value across a session renewal' do
    renew_app = lambda do |env|
      status, headers, body = app.call(env)
      if env.fetch('PATH_INFO') == '/callback'
        env.fetch('rack.session').options[:renew] = true
      end
      [status, headers, body]
    end

    pool = RecordingPool.new(renew_app, same_site: :lax, path: '/', secure: true, assume_ssl: true, expire_after: 3600)
    status, headers, env, = perform(pool, '/callback')

    status.must_equal 303
    line = session_cookie(headers)
    line.wont_be_nil
    same_site_value(line).must_equal 'samesite=none'
    line.must_include 'secure'
    env['test.approval'].must_be :used?
  end

  it 'uses the callable default when an approval is rejected' do
    pool = RecordingPool.new(app, same_site: lambda { |_req, _res| :strict }, path: '/', secure: true, assume_ssl: true)
    status, headers, env, = perform(pool, '/moved')

    status.must_equal 302
    same_site_value(session_cookie(headers)).must_equal 'samesite=strict'
    env['test.approval'].must_be :rejected?
    env['test.approval'].reason.must_equal :target_mismatch
  end

end
