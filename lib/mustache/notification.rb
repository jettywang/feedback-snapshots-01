require 'mustache'
require 'mustache/notification/snippet'
require 'mustache/notification/layout_registry'
require 'mustache/notification/renderer'

class Mustache
  module Notification
    POLICIES = Renderer::POLICIES

    class << self
      # The global default applies to every renderer that does not pin
      # its own policy. It starts at :legacy so existing templates keep
      # working, and can be switched to :strict and rolled back again.
      def default_policy
        @default_policy || :legacy
      end

      def default_policy=(policy)
        unless POLICIES.include?(policy)
          raise ArgumentError, "unknown notification policy #{policy.inspect}"
        end

        @default_policy = policy
      end

      # Shared registry of approved layout fragments.
      def registry
        @registry ||= LayoutRegistry.new
      end

      # Convenience constructor for the normal output entry.
      def render(template, data = {}, **options)
        Renderer.new.render(template, data, **options)
      end

      # Convenience constructor for the extended output entry.
      def render_preview(template, data = {}, **options)
        Renderer.new.render_preview(template, data, **options)
      end

      def snippet(content, source)
        Snippet.new(content, source)
      end

      def reset!
        @default_policy = :legacy
        @registry = LayoutRegistry.new
      end
    end
  end
end
