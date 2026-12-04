# frozen_string_literal: true

module OpenFeature
  module SDK
    EvaluationDetails = Struct.new(:flag_key, :resolution_details, :default_value, keyword_init: true) do
      extend Forwardable

      def_delegators :resolution_details, :value, :reason, :variant, :error_code, :error_message, :flag_metadata

      # Stable mode only: whether the returned value is the caller's default rather than the provider's value.
      def used_default?
        !default_value.nil? && value.equal?(default_value)
      end
    end
  end
end
