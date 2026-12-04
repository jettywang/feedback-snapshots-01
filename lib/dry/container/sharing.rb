# frozen_string_literal: true

module Dry
  class Container
    # Explicit, source-bound approvals for resolving one registration on behalf
    # of another consumer (a business namespace or role).
    #
    # Normal container resolution never consults this registry. A consumer may
    # only read a shared registration through {Mixin#resolve_shared}, and only
    # after the owning business has recorded an approval for that consumer and
    # key. The approval names the exact source that was authorised. At
    # resolution time the source is traced through any explicitly registered
    # sharing aliases and compared with the source recorded at approval time,
    # so an alias cannot silently start pointing at a different registration.
    #
    # @example
    #   container.register("billing.client", -> { BillingClient.new }, memoize: true)
    #   container.register("reports.client", -> { ReportsClient.new }, memoize: true)
    #
    #   container.share_alias("reports.shared_client", "billing.client")
    #   container.approve_share(
    #     consumer: "reports",
    #     key: "shared_client",
    #     source: "reports.shared_client"
    #   )
    #
    #   container.resolve("reports.client")                 # => reports' own client
    #   container.resolve("billing.client")                 # => billing's own client
    #   container.resolve_shared("reports", "shared_client").object
    #   # => billing's approved client
    #
    # @api public
    module Sharing
      # Base class for sharing failures.
      #
      # @api public
      Error = Class.new(::StandardError)

      # Raised when a consumer asks for a shared key with no recorded approval.
      #
      # @api public
      NotApproved = Class.new(Error)

      # Raised when the approved source (or its alias target) is not registered.
      #
      # @api public
      UnknownSource = Class.new(Error)

      # Raised when an approved source now resolves through a different
      # registration than the one recorded at approval time.
      #
      # @api public
      SourceChanged = Class.new(Error)

      # Raised when sharing aliases form a cycle.
      #
      # @api public
      AliasCycle = Class.new(Error)

      # An immutable record of an explicit sharing approval.
      #
      # @api public
      class Grant
        # @return [String] consumer (business namespace or role) that may read
        attr_reader :consumer

        # @return [String] key the consumer asks for
        attr_reader :key

        # @return [String] source key that was authorised
        attr_reader :source

        # @return [String] registration the source resolved to when approved
        attr_reader :expected

        # @api private
        # @return [Dry::Container::Item] the exact registered item approved
        attr_reader :expected_item

        # @api private
        def initialize(consumer:, key:, source:, expected:, expected_item:)
          @consumer = consumer
          @key = key
          @source = source
          @expected = expected
          @expected_item = expected_item
          freeze
        end

        # @return [Hash{Symbol => String}]
        def to_h
          {consumer: consumer, key: key, source: source, expected_source: expected}
        end

        # @return [String]
        def inspect
          "#<#{self.class} consumer=#{consumer.inspect} key=#{key.inspect} " \
            "source=#{source.inspect} expected_source=#{expected.inspect}>"
        end
      end

      # The observable result of one approved shared resolution.
      #
      # @api public
      class Decision
        # @return [String] consumer that performed the resolution
        attr_reader :consumer

        # @return [String] key the consumer asked for
        attr_reader :key

        # @return [String] final registration that supplied the object
        attr_reader :source

        # @return [Array<String>] alias path traced to the final registration
        attr_reader :alias_path

        # @return [Object] the resolved object
        attr_reader :object

        # @api private
        def initialize(consumer:, key:, source:, alias_path:, object:)
          @consumer = consumer
          @key = key
          @source = source
          @alias_path = alias_path.freeze
          @object = object
          freeze
        end

        # @return [Bool] a decision is only produced after an explicit approval
        def approved?
          true
        end

        # @return [Hash{Symbol => Object}]
        def to_h
          {consumer: consumer, key: key, source: source, alias_path: alias_path,
           object: object}
        end

        # @return [String]
        def inspect
          "#<#{self.class} consumer=#{consumer.inspect} key=#{key.inspect} " \
            "source=#{source.inspect}>"
        end
      end

      # Per-container storage for aliases, approvals and resolved decisions.
      #
      # @api private
      class Registry
        # @api private
        def initialize
          @_mutex = ::Mutex.new
          @aliases = {}
          @grants = {}
          @decisions = []
        end

        # @api private
        def initialize_copy(other)
          super
          @_mutex = ::Mutex.new
          @aliases = other.aliases.dup
          @grants = other.grants.dup
          @decisions = other.decisions.dup
        end

        # Register a sharing-only alias route. This does not grant access and
        # does not appear in the container's normal registry.
        #
        # @api public
        def add_alias(alias_key, target)
          alias_key = normalize(alias_key)
          target = normalize(target)
          if alias_key == target
            raise Error, "a sharing alias cannot point at itself: #{alias_key.inspect}"
          end

          @_mutex.synchronize do
            # Re-pointing an alias is allowed, but approved shares record the
            # registration they reached at approval time and reject a later
            # mismatch at resolution time.
            @aliases[alias_key] = target.freeze
          end

          self
        end

        # Record an explicit approval. The source is traced immediately so the
        # final registration and its item are captured; no registered factory
        # is called here. A source that does not reach a registration is
        # rejected before any value is fetched.
        #
        # @api public
        def approve(container, consumer, key, source)
          consumer = normalize(consumer)
          key = normalize(key)
          source = normalize(source)

          @_mutex.synchronize do
            grant_key = [consumer, key]
            existing = @grants[grant_key]

            if existing && existing.source != source
              raise Error, "share approval already recorded for " \
                "#{consumer.inspect}/#{key.inspect} from #{existing.source.inspect}"
            end

            path = traced(source)
            final = path.last

            unless container._container.key?(final)
              raise UnknownSource, "share approval for #{consumer.inspect}/#{key.inspect} " \
                "references unregistered source #{final.inspect}"
            end

            @grants[grant_key] = Grant.new(
              consumer: consumer,
              key: key,
              source: source,
              expected: final,
              expected_item: container._container.fetch(final)
            )
          end

          self
        end

        # Resolve only through the approved route for this consumer/key.
        #
        # There is deliberately no fallback to normal container resolution:
        # a same-named local registration cannot stand in for a missing
        # approval, and a missing source cannot be filled by another entry.
        #
        # The item actually reached is compared with the item approved, so a
        # replaced registration is detected even when the key still exists.
        # The approved item is invoked directly: the container's fallback block
        # and any custom resolver are not consulted, since either could
        # substitute a registration that was never approved.
        #
        # @api public
        def resolve(container, consumer, key)
          consumer = normalize(consumer)
          key = normalize(key)
          grant = @_mutex.synchronize { @grants[[consumer, key]] }

          unless grant
            raise NotApproved, "no share approval for consumer #{consumer.inspect} " \
              "and key #{key.inspect}"
          end

          path = @_mutex.synchronize { traced(grant.source) }
          final = path.last

          if final != grant.expected
            raise SourceChanged, "approved share for #{consumer.inspect}/#{key.inspect} " \
              "was recorded for #{grant.expected.inspect} but now resolves to #{final.inspect}"
          end

          unless container._container.key?(final)
            raise UnknownSource, "approved share for #{consumer.inspect}/#{key.inspect} " \
              "references unregistered source #{final.inspect}"
          end

          item = container._container.fetch(final)

          unless item.equal?(grant.expected_item)
            raise SourceChanged, "approved share for #{consumer.inspect}/#{key.inspect} " \
              "was granted to #{grant.expected.inspect} but the registration was replaced"
          end

          object = item.call

          decision = Decision.new(
            consumer: consumer,
            key: key,
            source: final,
            alias_path: path,
            object: object
          )

          @_mutex.synchronize { @decisions << decision }
          decision
        end

        # @api public
        def grant(consumer, key)
          @_mutex.synchronize { @grants[[normalize(consumer), normalize(key)]] }
        end

        # @api public
        def aliases
          @_mutex.synchronize { @aliases.dup }
        end

        # @api public
        def grants
          @_mutex.synchronize { @grants.dup }
        end

        # @api public
        def decisions
          @_mutex.synchronize { @decisions.dup }
        end

        private

        # Follow sharing aliases from the approved source to the registration
        # that will actually be called. Cycles are rejected; a target that is
        # itself an alias continues the walk.
        def traced(source)
          path = [source]
          seen = {}
          current = source

          while (target = @aliases[current])
            if seen.key?(current)
              raise AliasCycle, "sharing alias cycle detected: #{path.inspect}"
            end

            seen[current] = true
            current = target
            path << current

            if path.length > 1_000
              raise AliasCycle, "sharing alias chain is too deep: #{path.inspect}"
            end
          end

          path
        end

        def normalize(value)
          value.to_s.dup.freeze
        end
      end
    end
  end
end
