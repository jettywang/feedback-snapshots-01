# frozen_string_literal: true

module Dry
  class Container
    # A pending merge between two containers.
    #
    # A plan is built from the registrations actually present in the source
    # containers. Building the plan does not touch either container, so the
    # entries of the receiving container stay in place until the plan is
    # approved.
    #
    # @example
    #
    #   container.register(:client, "current")
    #   other.register(:client, "candidate")
    #
    #   plan = container.merge_plan(other)
    #   plan.conflicts? # => true
    #   plan.conflict_keys # => ["client"]
    #   container.resolve(:client) # => "current"
    #
    #   result = plan.approve
    #   container.resolve(:client) # => "candidate"
    #
    #   result.rollback
    #   container.resolve(:client) # => "current"
    #
    # @api public
    class Merge
      # A key that appears in both containers.
      #
      # @api public
      class Conflict
        # @return [String] the conflicting key (already namespace-prefixed)
        attr_reader :key

        # @return [Dry::Container::Item] the item currently registered
        attr_reader :current

        # @return [Dry::Container::Item] the item registered in the other container
        attr_reader :candidate

        # @api private
        def initialize(key, current, candidate)
          @key = key
          @current = current
          @candidate = candidate
        end

        # @api public
        def to_s
          key
        end
      end

      # The state of a container at a given point in time, kept so that values
      # can be re-checked and restored. Entries are the exact registered items,
      # not copies rebuilt from scratch.
      #
      # @api public
      class Snapshot
        # @return [Hash{String => Dry::Container::Item}] registered items by key
        attr_reader :entries

        # @api private
        def initialize(entries)
          @entries = entries.each_with_object({}) { |(key, item), hsh| hsh[key] = item }
          @entries.freeze
          freeze
        end

        # @return [Array<String>] the keys present in the snapshot
        def keys
          entries.keys
        end

        # @return [Dry::Container::Item] the item registered under +key+
        #
        # @raise [Dry::Container::KeyError] if the key was not present
        def fetch(key)
          raise missing_key(key) unless entries.key?(key.to_s)

          entries.fetch(key.to_s)
        end

        # @return [Bool] whether +key+ was present in the snapshot
        def key?(key)
          entries.key?(key.to_s)
        end

        # The item registered under the key, if any.
        #
        # @return [Dry::Container::Item, nil]
        def [](key)
          entries[key.to_s]
        end

        # Resolve the item that was registered when the snapshot was taken.
        #
        # @return [Mixed]
        def resolve(key, &block)
          item = entries[key.to_s]

          if item
            item.call
          elsif block
            block.call(key)
          else
            raise missing_key(key)
          end
        end

        private

        # @api private
        def missing_key(key)
          ::Dry::Container::KeyError.new(
            %(key not found: "#{key}"), key: key.to_s
          )
        end
      end

      # The outcome of approving a plan.
      #
      # @api public
      class Result
        # @return [Merge] the plan that was approved
        attr_reader :plan

        # @return [Snapshot] the state of the receiver right before the merge
        attr_reader :snapshot

        # @return [Array<String>] the keys added by the merge
        attr_reader :added

        # @return [Array<String>] the keys replaced by the merge
        attr_reader :replaced

        # @api private
        def initialize(plan, snapshot, added, replaced)
          @plan = plan
          @snapshot = snapshot
          @added = added.freeze
          @replaced = replaced.freeze
          @rolled_back = false
        end

        # @return [Bool] whether the merge changed any key
        def changed?
          !added.empty? || !replaced.empty?
        end

        # @return [Bool] whether the merge was applied
        def approved?
          true
        end

        # @return [Bool] whether the merge was rolled back
        def rolled_back?
          @rolled_back
        end

        # Undo the changes made by this merge. Replaced keys get their original
        # items back (the very same objects, cached values included); added keys
        # are removed. Keys not touched by the merge are left alone.
        #
        # @return [Dry::Container::Mixin] the receiver
        #
        # @api public
        def rollback
          if rolled_back?
            plan.receiver
          else
            plan.restore(self)
            @rolled_back = true
            plan.receiver
          end
        end

        alias_method :revert, :rollback
      end

      # @return [Dry::Container::Mixin] the receiving container
      attr_reader :receiver

      # @return [Dry::Container::Mixin] the container being merged in
      attr_reader :other

      # @return [String, nil] the namespace prefix applied to incoming keys
      attr_reader :namespace

      # @return [Array<Conflict>] keys present in both containers
      attr_reader :conflicts

      # @return [Array<String>] incoming keys that are not present in the receiver
      attr_reader :added

      # @return [Proc, nil] the explicit overrule rule used to settle conflicts
      attr_reader :rule

      # @api private
      def initialize(receiver, other, namespace: nil, override: nil, &block)
        @receiver = receiver
        @other = other
        @namespace = namespace
        @rule = override || block
        @approved = false
        @result = nil
        @snapshot = Snapshot.new(receiver._container)

        calculate
      end

      # The state of the receiver when the plan was built. This keeps the old
      # values available for re-checking even after the plan is approved.
      #
      # @return [Snapshot]
      attr_reader :snapshot

      # @return [Bool] whether incoming keys collide with registered keys
      def conflicts?
        !conflicts.empty?
      end

      # @return [Array<String>] the conflicting keys, in registration order
      def conflict_keys
        conflicts.map(&:key)
      end

      # @return [Bool] whether +key+ is registered in both containers
      def conflicting?(key)
        conflicts.any? { |conflict| conflict.key == key.to_s }
      end

      # @return [Bool] whether an explicit overrule rule was provided
      def rule?
        !rule.nil?
      end

      alias_method :overridable?, :rule?

      # Deciding a conflict through the overrule rule. Rules that accept a key
      # are called as +rule.(key, current, candidate)+; two-argument rules get
      # +rule.(current, candidate)+, matching Hash#merge semantics.
      #
      # @api private
      def resolve(key, current, candidate)
        if rule.respond_to?(:arity) && rule.arity == 2
          rule.call(current, candidate)
        else
          rule.call(key, current, candidate)
        end
      end

      # Apply the merge when it can be settled without an approval.
      #
      # A merge is automatic when it only adds keys, or when every conflict is
      # settled by an explicit overrule rule.
      #
      # @return [Result]
      #
      # @raise [Dry::Container::Error] if the merge needs approval
      #
      # @api public
      def apply
        recalculate

        unless automatic?
          raise Error,
                "merge conflicts with #{conflict_keys.inspect}; " \
                "review them and call #approve, or pass an override rule"
        end

        approve
      end

      # @return [Bool] whether the merge can be applied without an approval
      def automatic?
        !conflicts? || rule?
      end

      # Recalculate the candidate view from the registrations actually present
      # in both containers. Safe to call before approval; it never changes the
      # receiver.
      #
      # @return [Merge] self
      #
      # @api public
      def recalculate
        calculate
        self
      end

      # Approve and apply the merge. The state of the receiver right before the
      # merge is captured for {Result#rollback}.
      #
      # @return [Result]
      #
      # @raise [Dry::Container::Error] if the plan was already approved
      #
      # @api public
      def approve
        raise Error, "merge was already approved" if approved?

        calculate
        result = commit
        @approved = true
        @result = result
      end

      alias_method :commit, :approve

      # @return [Bool] whether the plan has been approved
      def approved?
        @approved
      end

      # @return [Result, nil] the outcome of the last approval
      attr_reader :result

      # Undo the last approval of this plan. This is a convenience for
      # {Result#rollback}.
      #
      # @return [Dry::Container::Mixin] the receiver
      #
      # @raise [Dry::Container::Error] if the plan was not approved
      #
      # @api public
      def rollback
        raise Error, "merge was not approved" unless result

        result.rollback
      end

      alias_method :revert, :rollback

      # A container holding the merged view, for inspection without approving
      # the plan. The receiver is not changed.
      #
      # @return [Dry::Container::Mixin] a frozen container
      #
      # @api public
      def preview
        candidate = receiver.dup
        candidate._container.replace(merged_entries)
        candidate.freeze
      end

      # @return [Array<String>] all incoming keys, in registration order
      def keys
        incoming.keys
      end

      # @return [String] a short description of the plan
      def to_s
        "#<Dry::Container::Merge keys=#{keys.size} conflicts=#{conflicts.size}>"
      end

      # Restore the receiver to the state captured in the result. This is used
      # by {Result#rollback}; it is public so the result need not reach into
      # plan internals. A restored plan can be approved again.
      #
      # @param [Result] result
      #
      # @return [Dry::Container::Mixin] the receiver
      #
      # @api public
      def restore(result)
        result.added.each { |key| receiver._container.delete(key) }
        result.replaced.each do |key|
          receiver._container[key] = result.snapshot.fetch(key)
        end
        @approved = false
        receiver
      end

      private

      # @api private
      def calculate
        @incoming = nil
        @conflicts = []
        @added = []

        incoming.each do |key, candidate|
          if receiver._container.key?(key)
            @conflicts << Conflict.new(key, receiver._container[key], candidate)
          else
            @added << key
          end
        end
      end

      # @api private
      def incoming
        @incoming ||= other._container.each_with_object({}) do |(key, item), hsh|
          hsh[merge_key(key)] = item
        end
      end

      # @api private
      def merge_key(key)
        if namespace
          ::Dry::Container::PREFIX_NAMESPACE.call(namespace, key, receiver.config)
        else
          key
        end
      end

      # @api private
      def merged_entries
        entries = receiver._container.dup

        incoming.each do |key, candidate|
          entries[key] =
            if entries.key?(key)
              rule ? resolve(key, entries[key], candidate) : candidate
            else
              candidate
            end
        end

        entries
      end

      # @api private
      def commit
        entry_snapshot = Snapshot.new(receiver._container)
        receiver._container.replace(merged_entries)

        Result.new(self, entry_snapshot, added, conflict_keys)
      end
    end
  end
end
