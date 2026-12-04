# frozen_string_literal: true

require "delegate"

module Dry
  class Container
    # @api private
    class NamespaceDSL < ::SimpleDelegator
      # DSL for defining namespaces
      #
      # @param [Dry::Container::Mixin] container
      #   The container
      # @param [String] namespace
      #   The namespace (name)
      # @param [String] namespace_separator
      #   The namespace separator
      # @yield
      #   The block to evaluate to define the namespace
      #
      # @return [Mixed]
      #
      # @api private
      def initialize(container, namespace, namespace_separator, &block)
        @namespace = namespace
        @namespace_separator = namespace_separator

        super(container)

        if block.arity.zero?
          instance_eval(&block)
        else
          yield self
        end
      end

      def register(key, *args, &block)
        super(namespaced(key), *args, &block)
      end

      def namespace(namespace, &block)
        super(namespaced(namespace), &block)
      end

      # Confirm that one local registration may be read by another consumer.
      #
      # This runs inside the owning business's namespace, so the source is
      # always the fully namespaced local key. With `as:`, an explicit sharing
      # alias is registered under the consumer's namespace and the approval
      # names that alias.
      #
      # @example
      #   container.namespace("billing") do
      #     share("client", to: "reports", as: "shared_client")
      #   end
      #
      # @param [Mixed] key
      # @param [Mixed] to
      # @param [Mixed, nil] as
      #
      # @return [Dry::Container::NamespaceDSL] self
      #
      # @api public
      def share(key, to:, as: nil)
        source = namespaced(key)

        if as.nil?
          root.approve_share(consumer: to, key: key, source: source)
        else
          alias_key = [to, as].join(@namespace_separator)
          root.share_alias(alias_key, source)
          root.approve_share(consumer: to, key: as, source: alias_key)
        end

        self
      end

      def share_alias(key, source)
        super(namespaced(key), source)
      end

      def import(namespace)
        namespace(namespace.name, &namespace.block)

        self
      end

      def resolve(key)
        super(namespaced(key))
      end

      private

      # The underlying container, even when this DSL is nested inside another.
      def root
        container = __getobj__
        container = container.__getobj__ while container.is_a?(::Dry::Container::NamespaceDSL)
        container
      end

      def namespaced(key)
        [@namespace, key].join(@namespace_separator)
      end
    end
  end
end
