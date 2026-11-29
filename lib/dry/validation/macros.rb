# frozen_string_literal: true

module Dry
  module Validation
    # API for registering and accessing Rule macros
    #
    # @api public
    module Macros
      module Registrar
        # Register a macro
        #
        # @example register a global macro
        #   Dry::Validation.register_macro(:even_numbers) do
        #     key.failure('all numbers must be even') unless values[key_name].all?(&:even?)
        #   end
        #
        # @example register a contract macro
        #   class MyContract < Dry::Validation::Contract
        #     register_macro(:even_numbers) do
        #       key.failure('all numbers must be even') unless values[key_name].all?(&:even?)
        #     end
        #   end
        #
        # @param [Symbol] name The name of the macro
        # @param [Array] args Optional default positional arguments for the macro
        #
        # @return [self]
        #
        # @see Macro
        #
        # @api public
        def register_macro(...)
          macros.register(...)
          self
        end

        # Replace an already registered macro
        #
        # This is meant for staged rollouts: existing contract instances keep
        # the macro snapshot they were created with, while instances created
        # afterwards resolve the replacement.
        #
        # @example
        #   MyContract.replace_macro(:safe_url) do
        #     key.failure("must use https") unless value.start_with?("https://")
        #   end
        #
        # @param [Symbol] name The name of the macro
        # @param [Array] args Optional default positional arguments for the macro
        #
        # @return [self]
        #
        # @see Container#replace
        #
        # @api public
        def replace_macro(...)
          macros.replace(...)
          self
        end
      end

      # Registry for macros
      #
      # @api public
      class Container
        include Core::Container::Mixin

        # Set the contract class a container belongs to
        #
        # This is used to tell inherited macros apart from locally defined ones.
        #
        # @return [self]
        #
        # @api private
        attr_writer :owner

        # Register a new macro
        #
        # Registering a macro that is already defined for the same container
        # raises `Dry::Core::Container::KeyError`. Registering a macro inherited
        # from an ancestor contract records a local override instead.
        #
        # @example in a contract class
        #   class MyContract < Dry::Validation::Contract
        #     register_macro(:even_numbers) do
        #       key.failure('all numbers must be even') unless values[key_name].all?(&:even?)
        #     end
        #   end
        #
        # @param [Symbol] name The name of the macro
        #
        # @return [self]
        #
        # @api public
        def register(name, *args, &block)
          overridden_owner = inherited?(name) ? self[name].owner : nil
          _container.delete(name.to_s) if overridden_owner

          macro = build_macro(
            name,
            args: args,
            block: block,
            overridden_owner: overridden_owner
          )

          super(name, macro, call: false, &nil)
          self
        end

        # Replace an already registered macro
        #
        # When the macro is inherited, the replacement is recorded as a local
        # override. When it is defined locally, the definition is updated in
        # place.
        #
        # @param [Symbol] name The name of the macro
        #
        # @return [self]
        #
        # @api public
        def replace(name, *args, &block)
          overridden_owner = inherited?(name) ? self[name].owner : nil
          _container.delete(name.to_s) if key?(name)

          macro = build_macro(
            name,
            args: args,
            block: block,
            overridden_owner: overridden_owner
          )

          Core::Container::Mixin.instance_method(:register).bind_call(
            self, name, macro, call: false
          )
          self
        end

        # Return a copy with a replaced macro
        #
        # The receiver is not modified. This can be used to build a staged
        # macro set for a subset of contract instances.
        #
        # @example
        #   staged = MyContract.macros.with(:safe_url) { ... }
        #   MyContract.new(macros: staged)
        #
        # @return [Container]
        #
        # @api public
        def with(name, *args, &block)
          copy = dup
          copy.replace(name, *args, &block)
          copy[name].instance_variable_set(:@owner, nil)
          copy
        end

        # Resolve a macro, refreshing inherited entries first
        #
        # @api public
        def resolve(key, &)
          refresh_inherited!(key)
          materialize_ancestor!(key)
          super
        end

        # Check whether a macro is registered, refreshing inherited entries
        #
        # @api public
        def key?(key)
          refresh_inherited!(key)
          super || materialize_ancestor!(key)
        end

        # Return registered names, including inherited macros
        #
        # @api public
        def keys
          materialize_ancestors!

          (_container.keys + ancestor_containers.flat_map(&:keys)).uniq
        end

        # Copy inherited entries from ancestor containers
        #
        # @return [self]
        #
        # @api private
        def materialize_ancestors!
          return self if detached?

          ancestor_containers.reverse_each do |container|
            container.keys.each { |name| materialize_ancestor!(name) }
          end

          _container.keys.each { |name| refresh_inherited!(name) }
          self
        end

        # Check whether a registered macro comes from an ancestor
        #
        # @return [Boolean]
        #
        # @api private
        def inherited?(name)
          return false unless @owner

          macro = key?(name) ? self[name] : nil
          return false if macro.nil?

          owner = macro.owner
          !owner.nil? && !owner.equal?(@owner)
        end

        # Build a read-only snapshot of the registered macros
        #
        # Inherited macros are materialized first, and the resulting snapshot
        # no longer tracks later changes in the ancestor contracts. This is
        # what lets existing contract instances keep validating with the
        # approved macro definitions during a staged rollout.
        #
        # @return [Container]
        #
        # @api public
        def snapshot
          copy = dup
          copy.materialize_ancestors!

          snap = self.class.new
          snap.owner = @owner
          copy._container.each { |name, item| snap._container[name] = item }
          snap.instance_variable_set(:@detached, true)
          snap.freeze
        end

        private

        # @api private
        def detached?
          @detached || frozen?
        end

        # @api private
        def ancestor_containers
          return EMPTY_ARRAY if detached? || @owner.nil?

          containers = []
          klass = @owner.superclass

          while klass.respond_to?(:macros)
            containers << klass.macros
            klass = klass.superclass
          end

          containers
        end

        # @api private
        def materialize_ancestor!(name)
          return false if detached?

          key = name.to_s
          return true if _container.key?(key)

          container = ancestor_containers.find { |ancestor|
            ancestor._container.key?(key)
          }
          return false if container.nil?

          _container[key] = config.registry.factory.call(
            container._container[key].call, call: false
          )
          true
        end

        # @api private
        def refresh_inherited!(name)
          return if detached?

          key = name.to_s
          entry = _container[key]
          return if entry.nil?

          current = entry.call
          owner = current.owner
          return if owner.nil? || owner.equal?(@owner)
          return unless owner.respond_to?(:macros)

          return unless owner.macros.key?(key)

          replacement = owner.macros[key]
          return if replacement.equal?(current)

          _container[key] = config.registry.factory.call(replacement, call: false)
        end

        # @api private
        def build_macro(name, args:, block:, overridden_owner: nil)
          Macro.new(
            name,
            args: args,
            block: block,
            owner: @owner,
            overridden_owner: overridden_owner
          )
        end
      end

      # Return a registered macro
      #
      # @param [Symbol] name The name of the macro
      #
      # @return [Proc]
      #
      # @api public
      def self.[](name)
        container[name]
      end

      # Register a global macro
      #
      # @see Container#register
      #
      # @return [Macros]
      #
      # @api public
      def self.register(...)
        container.register(...)
        self
      end

      # Replace a global macro
      #
      # @see Container#replace
      #
      # @return [Macros]
      #
      # @api public
      def self.replace(...)
        container.replace(...)
        self
      end

      # @api private
      def self.container
        @container ||= Container.new
      end
    end

    # Acceptance macro
    #
    # @api public
    Macros.register(:acceptance) do
      key.failure(:acceptance, key: key_name) unless values[key_name].equal?(true)
    end
  end
end
