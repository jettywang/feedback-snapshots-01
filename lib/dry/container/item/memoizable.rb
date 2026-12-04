# frozen_string_literal: true

require "dry/container/item"

module Dry
  class Container
    class Item
      # Memoizable class to store and execute item calls
      #
      # @api public
      #
      class Memoizable < Item
        # @return [Mutex] the stored mutex
        attr_reader :memoize_mutex

        # Returns a new Memoizable instance
        #
        # @param [Mixed] item
        # @param [Hash] options
        #
        # @raise [Dry::Container::Error]
        #
        # @return [Dry::Container::Item::Base]
        def initialize(item, options = {})
          super
          raise_not_supported_error unless callable?

          @memoize_mutex = ::Mutex.new
        end

        # Returns the result of item call using a syncronized mutex
        #
        # The lifecycle status is updated around the factory invocation so
        # that a manifest reader can observe `:building` (reported as
        # `:preparing`) while the factory is paused inside this call. Status
        # reads use a separate mutex and never block on `memoize_mutex`.
        #
        # @return [Dry::Container::Item::Base]
        def call
          memoize_mutex.synchronize do
            if @memoized_item
              @memoized_item
            else
              mark_building!

              begin
                @memoized_item = item.call
              rescue StandardError
                mark_pending!
                raise
              end

              mark_ready!
              @memoized_item
            end
          end
        end

        private

        # @private
        def raise_not_supported_error
          raise ::Dry::Container::Error, "Memoize only supported for a block or a proc"
        end
      end
    end
  end
end
