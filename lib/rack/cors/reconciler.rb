# frozen_string_literal: true

module Rack
  class Cors
    # Opt-in convention for deployments where more than one layer emits
    # CORS response headers onto the same response (for example an inner
    # application and an outer reverse proxy that each run their own CORS
    # logic on different routes).
    #
    # Convention: every participating layer records exactly one decision
    # per request through Reconciler.record(env, layer, headers). A
    # decision either grants (the access-control-* claims the layer itself
    # authorized) or misses (an empty hash). The reconciler, mounted
    # outermost, then guarantees that the Access-Control-Allow-Origin and
    # Access-Control-Allow-Credentials headers that actually ship can be
    # traced back to the authorization of one and the same layer:
    #
    # * a single granting layer, or several layers whose grants agree,
    #   keeps the response untouched;
    # * conflicting grants, or response claims no recorded layer
    #   authorized, fail closed: the origin (and credentials) headers are
    #   stripped;
    # * credentials survive only when every layer that granted the origin
    #   also granted credentials for it, so a response never combines one
    #   layer's origin with another layer's credentials;
    # * non-CORS headers are never touched;
    # * Vary gains Origin for actual requests and additionally
    #   Access-Control-Request-Method / Access-Control-Request-Headers for
    #   preflights, so the browser caches the two response classes
    #   independently.
    #
    # Every reconciled response carries a trace header naming the layer
    # whose authorization shipped, or the reason the unsafe claims were
    # stripped.
    class Reconciler
      DECISIONS_KEY = 'rack.cors.decisions'
      TRACE_HEADER = 'x-rack-cors-reconciled'

      ALLOW_ORIGIN = 'access-control-allow-origin'
      ALLOW_CREDENTIALS = 'access-control-allow-credentials'

      ACTUAL_VARY = ['Origin'].freeze
      PREFLIGHT_VARY = ['Origin', 'Access-Control-Request-Method', 'Access-Control-Request-Headers'].freeze

      Decision = Struct.new(:layer, :headers) do
        def origin
          headers[ALLOW_ORIGIN]
        end

        def credentials?
          headers[ALLOW_CREDENTIALS] == 'true'
        end

        def grant?
          !origin.nil?
        end
      end

      # Records one layer's decision. +headers+ are the access-control-*
      # claims this layer authorized for the current request, or an empty
      # hash when the layer did not match.
      def self.record(env, layer, headers)
        normalized = headers.each_with_object({}) do |(key, value), memo|
          memo[key.to_s.downcase] = value
        end
        (env[DECISIONS_KEY] ||= []) << Decision.new(layer, normalized)
      end

      def initialize(app, trace_header: TRACE_HEADER)
        @app = app
        @trace_header = trace_header
      end

      def call(env)
        status, headers, body = @app.call(env)
        reconcile(env, headers, env[DECISIONS_KEY] || [])
        [status, headers, body]
      end

      private

      def reconcile(env, headers, decisions)
        apply_vary(env, headers, decisions)
        return if decisions.empty?
        return unless headers.key?(ALLOW_ORIGIN) || headers.key?(ALLOW_CREDENTIALS)

        grants = decisions.select(&:grant?)
        origins = grants.map(&:origin).uniq

        if grants.empty?
          strip(headers, ALLOW_ORIGIN, ALLOW_CREDENTIALS)
          trace(headers, 'stripped; reason=no-granting-layer')
        elsif origins.size > 1
          strip(headers, ALLOW_ORIGIN, ALLOW_CREDENTIALS)
          trace(headers, "stripped; reason=origin-conflict; layers=#{grants.map(&:layer).join(',')}")
        elsif headers[ALLOW_ORIGIN] != origins.first
          strip(headers, ALLOW_ORIGIN, ALLOW_CREDENTIALS)
          trace(headers, "stripped; reason=untraced-origin; origin=#{headers[ALLOW_ORIGIN]}")
        elsif headers[ALLOW_CREDENTIALS] == 'true' && !grants.all?(&:credentials?)
          headers.delete(ALLOW_CREDENTIALS)
          trace(headers, "stripped-credentials; reason=credentials-not-same-layer; layers=#{grants.reject(&:credentials?).map(&:layer).join(',')}")
        else
          trace(headers, "kept; source=#{grants.map(&:layer).uniq.join(',')}")
        end
      end

      # Direct requests and preflights each keep their own cache
      # dimensions; the two response classes never share Vary entries.
      def apply_vary(env, headers, decisions)
        return if decisions.empty? && !headers.key?(ALLOW_ORIGIN)

        dimensions = preflight?(env) ? PREFLIGHT_VARY : ACTUAL_VARY
        existing = headers['vary'] ? headers['vary'].split(/,\s*/) : []
        headers['vary'] = (existing + dimensions).uniq.join(', ')
      end

      def preflight?(env)
        env[REQUEST_METHOD] == OPTIONS && env[HTTP_ACCESS_CONTROL_REQUEST_METHOD]
      end

      def strip(headers, *names)
        names.each { |name| headers.delete(name) }
      end

      def trace(headers, message)
        headers[@trace_header] = message if @trace_header
      end
    end
  end
end
