# frozen_string_literal: true

module Dry
  module Validation
    # Configuration for contracts
    #
    # @see Contract#config
    #
    # @api public
    class Config < Schema::Config
      setting :macros, default: Macros::Container.new, constructor: :dup.to_proc

      # Key used to read trusted roles from the service-provided context
      #
      # Roles read from this key are considered confirmed by the application.
      # Values submitted with the form are never used for authorization.
      #
      # @return [Symbol]
      #
      # @api public
      setting :authorization_key, default: :roles

      # @api private
      def dup
        config = super
        config.macros = macros.dup
        config
      end
    end
  end
end
