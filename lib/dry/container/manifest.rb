# frozen_string_literal: true

module Dry
  class Container
    # A read-only, controlled view of the registrations held by a container.
    #
    # A manifest is the public "dependency ledger" behind a status page: it
    # lists registered dependency names together with their preparation state.
    # Building one only reads registration metadata and the observable
    # lifecycle state of each {Item}. It never calls a registered factory,
    # never waits on a construction mutex and never releases the registered
    # objects or their inspect output.
    #
    # @example
    #   container.register(:billing, memoize: true) { BillingClient.new }
    #   container.register(:currency, CurrencyClient.new, public: true)
    #   container.namespace(:internal) do
    #     register(:token) { SecretToken.new }
    #   end
    #
    #   container.manifest.map { |entry| [entry.name, entry.state] }
    #   # => [["billing", :pending], ["currency", :ready], ["internal.token", :pending]]
    #
    #   container.public_manifest.rows
    #   # => [{ name: "currency", state: :ready, ready: true, approved: true }]
    #
    # @api public
    class Manifest
      # Approval markers accepted on a registration's options. A registration
      # carrying any of these set to a truthy value is cleared for public
      # output even when it lives inside a nested namespace.
      #
      # @api private
      APPROVAL_MARKERS = %i[public approved exposed visible].freeze

      # One controlled row of a {Manifest}.
      #
      # The entry keeps a reference to the underlying {Item} for internal use
      # but the reference is never part of the public representation.
      #
      # @api public
      class Entry
        # @return [String] the stringified, fully namespaced registration name
        attr_reader :name

        # @return [Symbol] `:ready`, `:preparing` or `:pending`
        attr_reader :state

        # @return [Boolean] whether the registration is cleared for public output
        attr_reader :approved

        # @api private
        attr_reader :item

        # @api private
        def initialize(name:, state:, approved:, item:)
          @name = name
          @state = state
          @approved = approved
          @item = item
        end

        # @return [Bool] whether the dependency is constructed and usable now
        def ready?
          state == :ready
        end

        # Alias for {#ready?} emphasizing that a memoized construction is cached.
        def cached?
          ready?
        end

        # @return [Bool] whether a factory has started but not finished
        def preparing?
          state == :preparing
        end

        # Alias for {#preparing?} matching the item lifecycle vocabulary.
        def building?
          preparing?
        end

        # @return [Bool] whether a factory has not been constructed yet
        def pending?
          state == :pending
        end

        # Alias for {#pending?} emphasizing the missing construction.
        def unbuilt?
          pending?
        end

        # @return [Bool] whether the registration is approved for public output
        def approved?
          approved
        end

        # The controlled, serializable representation of the entry. Only the
        # approved fields are released; the wrapped object and its source are
        # never included.
        #
        # @return [Hash{Symbol => Object}]
        def to_h
          {name: name, state: state, ready: ready?, approved: approved?}
        end

        # Hash-style access so entries can be consumed as row hashes.
        #
        # @param [String, Symbol] key
        #
        # @return [Object]
        def [](key)
          case key.to_s
          when "name" then name
          when "state" then state
          when "ready" then ready?
          when "approved" then approved?
          end
        end

        # @return [Array<Symbol>] the keys exposed by {#[]} and {#to_h}
        def keys
          %i[name state ready approved]
        end

        # A single-line, safe display for the duty page.
        #
        # @return [String]
        def to_s
          "#{name}: #{state}"
        end

        # @return [String]
        def inspect
          "#<#{self.class} name=#{name.inspect} state=#{state} approved=#{approved}>"
        end
      end

      include ::Enumerable

      # @return [Array<Entry>] the manifest entries in registration order
      attr_reader :entries

      # @api private
      def initialize(entries)
        @entries = entries.freeze
      end

      # Build a manifest from a container's internal registry hash
      # (`name => Item`).
      #
      # @param [Concurrent::Hash] registry
      #   the container's `_container` hash
      # @param [Hash] options
      # @option options [Array<String, Symbol>, String, Symbol] :only
      #   exact registration names to include; the list also counts as an
      #   explicit approval for the selected names
      # @option options [Array<String, Symbol>, String, Symbol] :except
      #   exact registration names to exclude
      # @option options [Array<String, Symbol>, String, Symbol] :namespace
      #   public namespace prefix(es); a key equal to a prefix or nested
      #   below it (joined with the container separator) is selected
      # @option options [Boolean] :public_only
      #   when true, only registrations carrying an approval marker
      #   (`public:`, `approved:`, `exposed:` or `visible:`) or listed in
      #   `:only` are selected
      # @yield [Entry] optional predicate; entries for which the block returns
      #   falsey are removed
      #
      # @return [Manifest]
      #
      # @api public
      def self.build(registry, options = {}, &filter)
        policy = Policy.new(options)

        entries = registry.map do |raw_name, item|
          name = raw_name.to_s
          Entry.new(
            name: name,
            state: item.manifest_state,
            approved: policy.approved?(name, item),
            item: item
          )
        end

        entries = entries.select { |entry| policy.selected?(entry) }
        entries = entries.select(&filter) if filter

        new(entries)
      end

      # Iterate the manifest entries.
      #
      # @return [Enumerator] if no block is given
      #
      # @api public
      def each(&block)
        return enum_for(:each) unless block_given?

        entries.each(&block)
      end

      # The controlled rows as plain hashes, safe to serialize or render.
      #
      # @return [Array<Hash{Symbol => Object}>]
      def rows
        entries.map(&:to_h)
      end

      # Names of the listed registrations.
      #
      # @return [Array<String>]
      def names
        entries.map(&:name)
      end

      # Entries whose dependency is ready.
      #
      # @return [Array<Entry>]
      def ready
        entries.select(&:ready?)
      end

      # Entries whose dependency is currently being prepared.
      #
      # @return [Array<Entry>]
      def preparing
        entries.select(&:preparing?)
      end

      # Entries whose factory has not been constructed yet.
      #
      # @return [Array<Entry>]
      def pending
        entries.select(&:pending?)
      end

      # Map each registration name to its observed state.
      #
      # @return [Hash{String => Symbol}]
      def statuses
        entries.to_h { |entry| [entry.name, entry.state] }
      end

      # Map each registration name to its readiness boolean.
      #
      # @return [Hash{String => Boolean}]
      def ready_map
        entries.to_h { |entry| [entry.name, entry.ready?] }
      end

      # The full controlled representation: name => row hash.
      #
      # @return [Hash{String => Hash{Symbol => Object}}]
      def to_h
        entries.to_h { |entry| [entry.name, entry.to_h] }
      end

      # Render the manifest as stable, single-line duty-page output.
      #
      # @param [String] separator
      #   placed between the name and the state
      #
      # @return [String]
      def render(separator: ": ")
        entries.map { |entry| "#{entry.name}#{separator}#{entry.state}" }.join("\n")
      end

      # @return [String]
      def to_s
        render
      end

      # @return [String]
      def inspect
        "#<#{self.class} entries=#{entries.size}>"
      end

      # Policy implementing the controlled output selection and approval
      # rules.
      #
      # @api private
      class Policy
        def initialize(options)
          @only = normalize(options[:only])
          @except = normalize(options[:except])
          @namespaces = normalize(options[:namespace] || options[:namespaces])
          @public_only = options.fetch(:public_only, false)
          @separator = options.fetch(:namespace_separator, ".")
        end

        def selected?(entry)
          name = entry.name

          return false if @only && !@only.include?(name)
          return false if @except&.include?(name)
          return false if @namespaces && !within_namespace?(name)
          return false if @public_only && !entry.approved

          true
        end

        def approved?(name, item)
          return true if @only&.include?(name)
          return true if @namespaces && within_namespace?(name)
          return true if marker_approved?(item)

          false
        end

        private

        def normalize(value)
          return nil if value.nil?

          Array(value).map { |name| name.to_s }
        end

        def marker_approved?(item)
          item.options.any? do |key, value|
            APPROVAL_MARKERS.include?(key) && truthy?(value)
          end
        end

        def within_namespace?(name)
          @namespaces.any? do |prefix|
            name == prefix || name.start_with?("#{prefix}#{@separator}")
          end
        end

        def truthy?(value)
          value != false && !value.nil?
        end
      end
    end
  end
end
