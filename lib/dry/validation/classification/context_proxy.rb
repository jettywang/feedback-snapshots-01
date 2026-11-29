# frozen_string_literal: true

require "delegate"

module Dry
  module Validation
    module Classification
      # Delegating wrapper around the rule context map that records writes
      # without changing the map's behavior
      #
      # @api private
      class ContextProxy < ::SimpleDelegator
        # @api private
        def initialize(map, tracker)
          super(map)
          @tracker = tracker
        end

        # @api private
        def []=(key, value)
          @tracker.record_write(key)
          __getobj__[key] = value
        end

        # @api private
        def store(key, value)
          @tracker.record_write(key)
          __getobj__.store(key, value)
        end
      end
    end
  end
end
