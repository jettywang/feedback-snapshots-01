# frozen_string_literal: true

require "concurrent/map"

require "dry/validation/constants"

module Dry
  module Validation
    # Transactional coordinator for the context shared between rules
    #
    # Rules receive a per-call {Context} instead of a plain mutable map. Every
    # rule runs inside its own transaction: values written through the context
    # land in a private scratch area that other rules cannot observe. A write
    # only becomes part of the durable, shared state once it is committed.
    #
    # A rule may publish evidence explicitly with {#commit}. When a rule finishes
    # without failures, its remaining scratch is committed automatically so that
    # subsequent rules can build on it. When a rule fails, its whole
    # transaction is rolled back, including values it committed explicitly, so a
    # failing rule never leaves intermediate conclusions behind for later rules.
    #
    # The values seeded through the contract (the default context and the
    # context passed to {Contract#call}) are treated as shared, read-only input:
    # they can be read and overridden on a scratch, but the originals are never
    # mutated.
    #
    # Each contract call builds a fresh {Context}, so parallel calls stay fully
    # isolated.
    #
    # @api public
    class Context
      # Durable values published by successfully completed rules
      #
      # @return [Concurrent::Map]
      #
      # @api private
      attr_reader :committed

      # Build a context seeded with shared, read-only input
      #
      # @param [Hash, Concurrent::Map] initial Values shared with every rule
      #
      # @api private
      def self.seed(initial = EMPTY_HASH)
        new(::Concurrent::Map.new.tap { |map| initial.each { |key, value| map[key] = value } })
      end

      # @api private
      def initialize(committed = ::Concurrent::Map.new)
        @committed = committed
        @scratch = nil
        @staged = nil
        @restore = nil
      end

      # Run a block inside a fresh, isolated rule transaction
      #
      # The block must return an object responding to `#failures` (the rule's
      # evaluator). When it produces no failures, the leftover scratch is
      # committed automatically. Otherwise every write made during the
      # transaction, including explicit commits, is rolled back.
      #
      # @return [Object] whatever the block returned
      #
      # @api private
      def transaction
        raise TransactionAlreadyActiveError if active?

        @scratch = {}
        @staged = {}
        @restore = []

        begin
          result = yield
          approved = result.failures.empty?
          @scratch.each { |key, value| promote(key, value) } if approved
          result
        ensure
          rollback unless approved
          @scratch = nil
          @staged = nil
          @restore = nil
        end
      end

      # Read the value visible to the currently running rule
      #
      # Scratch values take precedence over staged and committed values.
      #
      # @param [Object] key
      #
      # @return [Object]
      #
      # @api public
      def [](key)
        if active?
          @scratch.fetch(key) { @staged.fetch(key) { @committed[key] } }
        else
          @committed[key]
        end
      end

      # Write a value into the current rule's private scratch
      #
      # @param [Object] key
      # @param [Object] value
      #
      # @return [Object]
      #
      # @api public
      def []=(key, value)
        raise TransactionMissingError unless active?

        @scratch[key] = value
      end

      # Publish scratch values into the durable, shared state
      #
      # With no arguments every scratch value is committed. With one or more
      # keys, only those scratch values are committed. Committed values stay
      # visible to later rules only while the current rule succeeds; a failing
      # rule rolls them back.
      #
      # @param keys [Array<Object>] Scratch keys to publish
      #
      # @return [Array<Object>] The committed keys
      #
      # @api public
      def commit(*keys)
        raise TransactionMissingError unless active?

        keys = @scratch.keys if keys.empty?

        keys.each do |key|
          next unless @scratch.key?(key)

          promote(key, @scratch.delete(key))
        end

        keys
      end

      # Whether a rule transaction is currently active
      #
      # @return [Boolean]
      #
      # @api private
      def active?
        !@scratch.nil?
      end

      # Whether the durable state has no published values
      #
      # @return [Boolean]
      #
      # @api private
      def empty?
        @committed.empty?
      end

      # Number of durable, published values
      #
      # @return [Integer]
      #
      # @api private
      def size
        @committed.size
      end

      # Whether a key is visible to the current rule or already published
      #
      # @param [Object] key
      #
      # @return [Boolean]
      #
      # @api private
      def key?(key)
        if active?
          @scratch.key?(key) || @staged.key?(key) || @committed.key?(key)
        else
          @committed.key?(key)
        end
      end

      # Fetch a visible value, falling back to the block when absent
      #
      # @param [Object] key
      #
      # @return [Object]
      #
      # @api private
      def fetch(key, &block)
        return self[key] if key?(key)

        raise ::KeyError, "key not found: #{key.inspect}" unless block

        block.call
      end

      # Iterate over the durable, published values
      #
      # @return [Enumerator]
      #
      # @api private
      def each(&block)
        @committed.each(&block)
      end

      # Snapshot of the durable, published values
      #
      # @return [Hash]
      #
      # @api public
      def to_h
        @committed.each.to_h
      end

      private

      # Move a value into the durable layer and remember how to undo it
      #
      # @api private
      def promote(key, value)
        @restore << [key, @committed.key?(key), @committed[key]] unless @staged.key?(key)
        @staged[key] = value
        @committed[key] = value
      end

      # Undo every promotion performed by the current rule
      #
      # @api private
      def rollback
        @restore.reverse_each do |(key, existed, previous)|
          existed ? @committed[key] = previous : @committed.delete(key)
        end
      end

      # Error raised when writing outside of a rule transaction
      TransactionMissingError = ::Class.new(::RuntimeError)

      # Error raised when nesting transactions on the same context
      TransactionAlreadyActiveError = ::Class.new(::RuntimeError)
    end
  end
end
