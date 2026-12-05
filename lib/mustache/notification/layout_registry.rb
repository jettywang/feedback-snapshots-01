class Mustache
  module Notification
    # Registry of layout fragments that have been approved for markup.
    # Only values that enter a render through this registry may keep
    # their layout role under the strict policy; report text can never
    # be promoted to layout simply because its text happens to match an
    # approved fragment.
    class LayoutRegistry
      def initialize
        @fragments = {}
      end

      def register(name, content)
        @fragments[name.to_sym] = content.to_s
        content
      end

      def registered?(name)
        @fragments.key?(name.to_sym)
      end

      def fetch(name)
        @fragments.fetch(name.to_sym)
      end

      # Raises unless the requested fragment exists and still matches
      # the approved text. A match on visible text alone is not enough:
      # the fragment must have been registered by name.
      def ensure_approved(name, content)
        approved = @fragments[name.to_sym]
        if approved.nil? || approved != content.to_s
          raise UnregisteredLayoutError,
                "layout fragment #{name.inspect} is not registered or has changed"
        end

        content
      end

      def clear
        @fragments.clear
      end
    end

    # Raised when rendering asks for layout privileges for a fragment
    # that the registry has not approved.
    class UnregisteredLayoutError < StandardError; end
  end
end
