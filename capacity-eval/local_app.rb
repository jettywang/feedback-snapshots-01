# frozen_string_literal: true

require 'json'
require 'digest'
require 'securerandom'
require 'rack/request'
require 'rack/response'

require_relative 'pref_datasets'

module CapacityEval
  # The local preference app under test.
  #
  # Routes:
  #   GET /health                 -> 200 {"ok":true}
  #   GET /prefs/set?group=a|b&u=<ui_chars>[&drop=f1,f2]
  #       Builds the matched-length dataset, stores it in rack.session, and
  #       always sets a sibling csrf_token cookie (a realistic "other cookie").
  #       &drop removes top-level preference fields before storing, which
  #       models those field combinations having been moved to server storage.
  #   GET /prefs/get              -> returns the current session preferences
  #
  # The app itself is storage-agnostic: whether rack.session is a Cookie
  # middleware or a Pool middleware is decided by the harness stack.
  class PrefApp
    def initialize(csrf_token: SecureRandom.hex(16))
      @csrf_token = csrf_token
    end

    attr_reader :csrf_token

    def call(env)
      request = Rack::Request.new(env)

      case [request.request_method, request.path_info]
      when ['GET', '/health']
        json(200, { ok: true })
      when ['GET', '/prefs/set']
        group = request.params['group'] || 'a'
        total_ui = (request.params['u'] || '1600').to_i
        dataset = PrefDatasets.build(group, total_ui)

        dropped = (request.params['drop'] || '').split(',').map(&:strip).reject(&:empty?)
        dropped.each { |field| dataset.delete(field) }

        env['rack.session']['prefs'] = dataset

        body = {
          ok: true,
          group: group,
          requested_ui_chars: total_ui,
          actual_ui_chars: PrefDatasets.ui_chars(dataset),
          utf8_leaf_bytes: PrefDatasets.utf8_bytes(dataset),
          dropped_fields: dropped,
          sha256: digest(dataset)
        }
        json(200, body, set_csrf: true)
      when ['GET', '/prefs/get']
        prefs = env['rack.session']['prefs']
        json(200, {
          ok: true,
          has_prefs: !prefs.nil?,
          ui_chars: prefs ? PrefDatasets.ui_chars(prefs) : 0,
          sha256: prefs ? digest(prefs) : nil,
          prefs: prefs
        }, set_csrf: true)
      else
        json(404, { ok: false, error: 'not found' })
      end
    rescue StandardError => error
      json(500, { ok: false, error: "#{error.class}: #{error.message}" })
    end

    private

    def digest(object)
      Digest::SHA256.hexdigest(JSON.generate(object))
    end

    def json(status, payload, set_csrf: false)
      response = Rack::Response.new(JSON.generate(payload), status)
      response.set_header('Content-Type', 'application/json; charset=utf-8')
      if set_csrf
        # Sibling cookie set through Rack's own cookie API so it shares the
        # canonical 'set-cookie' header array with the session middleware
        # (hand-rolling a capitalized 'Set-Cookie' key in a raw hash would
        # split/merge case-variant keys in Rack 3 headers).
        response.set_cookie('csrf_token', value: @csrf_token, path: '/', httponly: true)
      end
      response.to_a
    end
  end

  # A Cookie middleware that records the exact encoded token and gate decision
  # for every write_session call, without changing production behavior.
  class MeasuringCookie < Rack::Session::Cookie
    attr_reader :measurements

    def initialize(app, options = {})
      @measurements = []
      super
    end

    def write_session(req, session_id, session, options)
      encoded = encode_session_data(session)
      limit = 4096 - @key.bytesize

      saved = super

      measurement = {
        encoded_bytes: encoded.bytesize,
        gate_limit: limit,
        gate_passed: encoded.bytesize <= limit,
        cookie_emitted: !saved.nil?,
        session_hash_keys: session.keys.map(&:to_s),
        marshal_session_bytes: ::Marshal.dump(session).bytesize,
        json_session_bytes: begin
                              ::JSON.generate(session).bytesize
                            rescue StandardError
                              nil
                            end
      }
      @measurements << measurement
      saved
    end

    def last_measurement
      @measurements.last
    end
  end
end
