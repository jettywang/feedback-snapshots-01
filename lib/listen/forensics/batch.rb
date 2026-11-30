# frozen_string_literal: true

module Listen
  module Forensics
    # An immutable group of file changes handed to an archiver in one delivery.
    # The same `id` is reused on every redelivery, so partial progress can be
    # correlated back to a known batch instead of being mixed into a new one.
    class Batch
      attr_reader :id, :modified, :added, :removed

      def initialize(id, modified: [], added: [], removed: [])
        @id = id
        @modified = modified.dup.freeze
        @added = added.dup.freeze
        @removed = removed.dup.freeze
        @entries = (@modified + @added + @removed).freeze
        freeze
      end

      def entries
        @entries
      end

      def size
        @entries.size
      end

      def ==(other)
        other.is_a?(self.class) &&
          id == other.id &&
          modified == other.modified &&
          added == other.added &&
          removed == other.removed
      end
      alias eql? ==

      def hash
        [self.class, id, modified, added, removed].hash
      end
    end
  end
end
