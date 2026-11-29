# frozen_string_literal: true

module Dry
  module Validation
    # Data classification levels used to trace how rule outputs (derived
    # values written to the rule context) may be disclosed
    #
    # Levels are ordered: public < internal < confidential. An output's
    # effective level is the highest of its declared level and the levels of
    # the inputs it actually read. When a read input has no declared level,
    # the output is marked as +PENDING+ (待查) instead of guessing.
    #
    # @api public
    module Classification
      # Safe to display publicly
      PUBLIC = :public

      # Internal use only
      INTERNAL = :internal

      # Confidential, most restrictive
      CONFIDENTIAL = :confidential

      # Marker used when dependencies are insufficient to decide a level
      PENDING = :pending

      # Ordered levels from least to most restrictive
      #
      # @return [Hash{Symbol => Integer}]
      #
      # @api public
      LEVELS = {PUBLIC => 0, INTERNAL => 1, CONFIDENTIAL => 2}.freeze

      # Validate a classification level
      #
      # @param level [Symbol]
      #
      # @return [Symbol] the same level
      #
      # @raise [ArgumentError] when the level is unknown
      #
      # @api private
      def self.validate!(level)
        return level if LEVELS.key?(level)

        raise ::ArgumentError,
              "unknown classification level: #{level.inspect} " \
              "(expected one of #{LEVELS.keys.map(&:inspect).join(', ')})"
      end

      # Return the most restrictive of the given levels
      #
      # @param levels [Array<Symbol, nil>]
      #
      # @return [Symbol, nil] nil when no known level was given
      #
      # @api public
      def self.max(*levels)
        levels.compact.max_by { |level| LEVELS.fetch(level) }
      end
    end
  end
end
