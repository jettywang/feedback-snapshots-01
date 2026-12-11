# frozen_string_literal: true

# Logic for serializing to/from JSON. We assume that the standard library's JSON
# module is good enough for our purposes.

require 'json'

module Que
  module Utils
    module JSONSerialization
      def serialize_json(object)
        JSON.dump(object)
      end

      def deserialize_json(json)
        # Allowing `create_additions` would be a security vulnerability.
        # The option was removed in the json 3.x gem, where parsed values are
        # always plain Ruby objects, so only pass it to older releases.
        if json_gem_supports_create_additions?
          JSON.parse(json, symbolize_names: true, create_additions: false)
        else
          JSON.parse(json, symbolize_names: true)
        end
      end

      def json_gem_supports_create_additions?
        return @json_supports_create_additions if defined?(@json_supports_create_additions)

        @json_supports_create_additions =
          Gem::Version.new(JSON::VERSION) < Gem::Version.new('3.0.0')
      end
    end
  end
end
