# frozen-string-literal: true

require_relative '../../spec_helper'

module Rack
  module Test
    module SessionErrorAttributionSpec
      TOKEN_HEADER = 'HTTP_X_SCENARIO_TOKEN'.freeze

      class ScenarioError < StandardError; end
      class AppEntryFailure < ScenarioError; end
      class BodyReadFailure < ScenarioError; end
      class CallbackFailure < ScenarioError; end

      # A response body that counts delivered chunks and close calls, and can
      # raise while being enumerated so the read fails after the body started.
      class TrackedBody
        attr_reader :close_count, :chunks_yielded

        def initialize(chunks, fail_after: nil)
          @chunks = chunks
          @fail_after = fail_after
          @close_count = 0
          @chunks_yielded = 0
        end

        def each
          delivered = 0
          @chunks.each do |chunk|
            delivered += 1
            @chunks_yielded += 1
            yield chunk
            if @fail_after && delivered >= @fail_after
              raise BodyReadFailure, "body read failed after #{delivered} chunk(s)"
            end
          end
        end

        def close
          @close_count += 1
        end
      end

      # One in-memory app reused by a single Rack::Test::Session. Every entry is
      # recorded together with the exact env hash the app received.
      class MemoryApp
        attr_reader :calls, :bodies

        def initialize
          @calls = []
          @bodies = {}
        end

        def call(env)
          token = env[TOKEN_HEADER]
          @calls << { path: env['PATH_INFO'], token: token, env: env }

          path = env['PATH_INFO']
          if path.start_with?('/scenario/')
            body = TrackedBody.new(["response-for-#{token}"])
            @bodies[token] = body
            [200, { 'content-type' => 'text/plain' }, body]
          elsif path == '/failure/app-entry'
            raise AppEntryFailure, 'app failed immediately after entering'
          elsif path == '/failure/body-read'
            body = TrackedBody.new(%w[partial-1 partial-2], fail_after: 1)
            @bodies[token] = body
            [200, { 'content-type' => 'text/plain' }, body]
          elsif path == '/failure/after-callback'
            body = TrackedBody.new(["response-for-#{token}"])
            @bodies[token] = body
            [200, { 'content-type' => 'text/plain' }, body]
          else
            [404, { 'content-type' => 'text/plain' }, ['not-found']]
          end
        end

        def body_for(token)
          @bodies[token]
        end

        def paths
          @calls.map { |call| call[:path] }
        end

        def tokens
          @calls.map { |call| call[:token] }
        end
      end
    end
  end
end

describe 'Rack::Test::Session consecutive failure attribution' do
  def request_capture(session, path, token)
    session.get(path, {}, Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER => token)
    nil
  rescue StandardError => error
    error
  end

  def build_recording_session
    app = Rack::Test::SessionErrorAttributionSpec::MemoryApp.new
    session = Rack::Test::Session.new(app)
    observations = []

    session.after_request do
      response = session.last_response
      observations << {
        token: session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER],
        path: session.last_request.env['PATH_INFO'],
        response: response,
        body: response.body,
      }
      if session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER] == 'callback-fail'
        raise Rack::Test::SessionErrorAttributionSpec::CallbackFailure, 'after_request observation failed'
      end
    end

    [app, session, observations]
  end

  it 'keeps the last issued request and the last completed response independent through three failure stages and recovery' do
    app, session, observations = build_recording_session

    # 1. One successful request establishes the reusable baseline.
    baseline_error = request_capture(session, '/scenario/baseline', 'baseline')
    baseline_error.must_be_nil
    baseline_request = session.last_request
    baseline_response = session.last_response

    baseline_response.body.must_equal 'response-for-baseline'
    baseline_response.status.must_equal 200
    app.body_for('baseline').close_count.must_equal 1
    observations.size.must_equal 1
    observations.last[:response].must_be_same_as baseline_response
    observations.last[:body].must_equal 'response-for-baseline'

    # 2. Path A: the app raises immediately after entering. The new request is
    #    recorded, but no response is produced for it.
    app_error = request_capture(session, '/failure/app-entry', 'app-fail')
    app_error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::AppEntryFailure
    app_error.message.must_include 'immediately after entering'

    app.calls.last[:path].must_equal '/failure/app-entry'
    app.calls.last[:token].must_equal 'app-fail'
    session.last_request.env.must_be_same_as app.calls.last[:env]
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'app-fail'
    session.last_request.wont_be_same_as baseline_request

    session.last_response.must_be_same_as baseline_response
    session.last_response.body.must_equal 'response-for-baseline'
    app.body_for('app-fail').must_be_nil
    observations.size.must_equal 1

    # 3. Recover with an independent success before the next failure.
    recovery1_error = request_capture(session, '/scenario/recover', 'recovery-1')
    recovery1_error.must_be_nil
    recovery1_request = session.last_request
    recovery1_response = session.last_response

    recovery1_response.wont_be_same_as baseline_response
    recovery1_response.body.must_equal 'response-for-recovery-1'
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'recovery-1'
    app.body_for('recovery-1').close_count.must_equal 1
    observations.size.must_equal 2
    observations.last[:response].must_be_same_as recovery1_response

    # 4. Path B: the response body starts yielding and then reading fails.
    body_error = request_capture(session, '/failure/body-read', 'body-fail')
    body_error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::BodyReadFailure
    body_error.message.must_include 'body read failed'

    failing_body = app.body_for('body-fail')
    failing_body.chunks_yielded.must_equal 1
    failing_body.close_count.must_equal 1

    session.last_request.env.must_be_same_as app.calls.last[:env]
    session.last_request.env['PATH_INFO'].must_equal '/failure/body-read'
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'body-fail'
    session.last_request.wont_be_same_as recovery1_request

    session.last_response.must_be_same_as recovery1_response
    session.last_response.body.must_equal 'response-for-recovery-1'
    observations.size.must_equal 2

    # 5. Recover again; the session must route a fresh response to the new request.
    recovery2_error = request_capture(session, '/scenario/recover', 'recovery-2')
    recovery2_error.must_be_nil
    recovery2_response = session.last_response

    recovery2_response.wont_be_same_as recovery1_response
    recovery2_response.body.must_equal 'response-for-recovery-2'
    app.body_for('recovery-2').close_count.must_equal 1
    observations.size.must_equal 3
    observations.last[:response].must_be_same_as recovery2_response

    # 6. Path C: the complete response is obtained and the after_request
    #    callback reads it, then the observation callback itself raises.
    callback_error = request_capture(session, '/failure/after-callback', 'callback-fail')
    callback_error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::CallbackFailure
    callback_error.message.must_include 'after_request observation failed'

    observations.size.must_equal 4
    observed = observations.last
    observed[:token].must_equal 'callback-fail'
    observed[:path].must_equal '/failure/after-callback'
    observed[:body].must_equal 'response-for-callback-fail'
    callback_response = observed[:response]
    callback_response.body.must_equal 'response-for-callback-fail'
    app.body_for('callback-fail').close_count.must_equal 1

    session.last_response.must_be_same_as callback_response
    session.last_response.body.must_equal 'response-for-callback-fail'
    session.last_request.env.must_be_same_as app.calls.last[:env]
    session.last_request.env['PATH_INFO'].must_equal '/failure/after-callback'
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'callback-fail'

    # 7. Final independent success confirms the cursors are not misaligned.
    final_error = request_capture(session, '/scenario/recover', 'recovery-3')
    final_error.must_be_nil
    final_request = session.last_request
    final_response = session.last_response

    final_response.wont_be_same_as callback_response
    final_response.body.must_equal 'response-for-recovery-3'
    final_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'recovery-3'
    final_request.env['PATH_INFO'].must_equal '/scenario/recover'
    app.body_for('recovery-3').close_count.must_equal 1
    observations.size.must_equal 5
    observations.last[:response].must_be_same_as final_response

    # The full phase trace: every request entered the same in-memory app in
    # order; only the five completions reached and were read by the callback.
    app.paths.must_equal [
      '/scenario/baseline',
      '/failure/app-entry',
      '/scenario/recover',
      '/failure/body-read',
      '/scenario/recover',
      '/failure/after-callback',
      '/scenario/recover',
    ]
    app.tokens.must_equal %w[
      baseline app-fail recovery-1 body-fail recovery-2 callback-fail recovery-3
    ]
    app.bodies.keys.sort.must_equal %w[
      baseline body-fail callback-fail recovery-1 recovery-2 recovery-3
    ]
    app.bodies.each_value { |body| body.close_count.must_equal 1 }
    observations.map { |record| record[:token] }.must_equal %w[
      baseline recovery-1 recovery-2 callback-fail recovery-3
    ]
    observations.each do |record|
      record[:response].body.must_equal "response-for-#{record[:token]}"
    end
    [app_error.class, body_error.class, callback_error.class].must_equal [
      Rack::Test::SessionErrorAttributionSpec::AppEntryFailure,
      Rack::Test::SessionErrorAttributionSpec::BodyReadFailure,
      Rack::Test::SessionErrorAttributionSpec::CallbackFailure,
    ]

    # The last issued request and the last completed response are the same,
    # final successful exchange after recovery.
    session.last_request.must_be_same_as final_request
    session.last_response.must_be_same_as final_response
  end

  it 'reports no response and still closes the body when the app-entry failure is the first request' do
    app = Rack::Test::SessionErrorAttributionSpec::MemoryApp.new
    session = Rack::Test::Session.new(app)

    error = request_capture(session, '/failure/app-entry', 'focus-app')
    error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::AppEntryFailure

    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'focus-app'
    session.last_request.env.must_be_same_as app.calls.last[:env]
    proc { session.last_response }.must_raise Rack::Test::Error
    app.body_for('focus-app').must_be_nil

    recovery = request_capture(session, '/scenario/baseline', 'focus-app-recover')
    recovery.must_be_nil
    session.last_response.body.must_equal 'response-for-focus-app-recover'
    app.body_for('focus-app-recover').close_count.must_equal 1
  end

  it 'closes the body exactly once when reading fails after the first chunk on the first request' do
    app = Rack::Test::SessionErrorAttributionSpec::MemoryApp.new
    session = Rack::Test::Session.new(app)

    error = request_capture(session, '/failure/body-read', 'focus-body')
    error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::BodyReadFailure

    body = app.body_for('focus-body')
    body.chunks_yielded.must_equal 1
    body.close_count.must_equal 1

    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'focus-body'
    session.last_request.env.must_be_same_as app.calls.last[:env]
    proc { session.last_response }.must_raise Rack::Test::Error

    recovery = request_capture(session, '/scenario/recover', 'focus-body-recover')
    recovery.must_be_nil
    session.last_response.body.must_equal 'response-for-focus-body-recover'
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'focus-body-recover'
    app.body_for('focus-body-recover').close_count.must_equal 1
  end

  it 'keeps the received response as last_response when the after_request callback fails on the first request' do
    app = Rack::Test::SessionErrorAttributionSpec::MemoryApp.new
    session = Rack::Test::Session.new(app)
    observed = nil

    session.after_request do
      observed = session.last_response
      if session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER] == 'focus-callback'
        raise Rack::Test::SessionErrorAttributionSpec::CallbackFailure, 'observation failed'
      end
    end

    error = request_capture(session, '/failure/after-callback', 'focus-callback')
    error.must_be_kind_of Rack::Test::SessionErrorAttributionSpec::CallbackFailure

    observed.must_be_kind_of Rack::MockResponse
    session.last_response.must_be_same_as observed
    session.last_response.body.must_equal 'response-for-focus-callback'
    app.body_for('focus-callback').close_count.must_equal 1
    session.last_request.env[Rack::Test::SessionErrorAttributionSpec::TOKEN_HEADER].must_equal 'focus-callback'

    recovery = request_capture(session, '/scenario/recover', 'focus-callback-recover')
    recovery.must_be_nil
    session.last_response.body.must_equal 'response-for-focus-callback-recover'
    app.body_for('focus-callback-recover').close_count.must_equal 1
  end
end
