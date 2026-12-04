# frozen_string_literal: true

require "dry/container/item"

module Dry
  class Container
    class Item
      # Callable class to returns a item call
      #
      # @api public
      #
      class Callable < Item
        # Returns the result of item call or item
        #
        # A callable (non-memoized) factory is marked `:building` for the
        # duration of its invocation so manifest readers can observe an
        # in-progress construction. Its status returns to `:pending` once the
        # invocation finishes because the container does not cache the result.
        #
        # @return [Mixed]
        def call
          return item unless callable?

          mark_building!
          begin
            item.call
          rescue StandardError
            mark_pending!
            raise
          ensure
            mark_pending! if status == :building
          end
        end
      end
    end
  end
end
