# frozen_string_literal: true

require_relative 'resources/cors_misconfiguration_error'

module Rack
  class Cors
    class Resources
      attr_reader :resources

      def initialize
        @origins = []
        @resources = []
        @public_resources = false
      end

      def origins(*args, &blk)
        @origins = args.flatten.reject { |s| s == '' }.map do |n|
          case n
          when Proc, Regexp, %r{^[a-z][a-z0-9.+-]*://}
            n
          when '*'
            @public_resources = true
            n
          else
            Regexp.compile("^[a-z][a-z0-9.+-]*:\\\/\\\/#{Regexp.quote(n)}$")
          end
        end.flatten
        @origins.push(blk) if blk
      end

      def resource(path, opts = {})
        @resources << Resource.new(public_resources?, path, opts)
      end

      def public_resources?
        @public_resources
      end

      def self.request_method(env)
        method = if env[Rack::Cors::REQUEST_METHOD] == Rack::Cors::OPTIONS &&
                    env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD]
                   env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD]
                 else
                   env[Rack::Cors::REQUEST_METHOD]
                 end

        method&.to_s&.upcase
      end

      def allow_origin?(source, env = {}, request_method = nil)
        return true if public_resources?

        request_method ||= self.class.request_method(env)

        !!@origins.detect do |origin|
          if origin.is_a?(Proc)
            invoke_origin(origin, source, env, request_method)
          elsif origin.is_a?(Regexp)
            source =~ origin
          else
            source == origin
          end
        end
      end

      def match_resource(path, env)
        @resources.detect { |r| r.match?(path, env) }
      end

      def resource_for_path(path)
        @resources.detect { |r| r.matches_path?(path) }
      end

      private

      def invoke_origin(origin, source, env, request_method)
        case origin.arity
        when 0 then origin.call
        when 1 then origin.call(source)
        when 2 then origin.call(source, env)
        else origin.call(source, env, request_method)
        end
      end
    end
  end
end
