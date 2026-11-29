# frozen_string_literal: true

module Dry
  module Validation
    module Classification
      # Records which value paths rules read and which context keys they
      # write while they run, so output classifications stay traceable
      #
      # @api private
      class Tracker
        Read = ::Struct.new(:rule, :path)
        Write = ::Struct.new(:rule, :key)

        # The rule currently being evaluated
        #
        # @api private
        attr_accessor :current_rule

        # @return [Array<Read>]
        #
        # @api private
        attr_reader :reads

        # @return [Array<Write>]
        #
        # @api private
        attr_reader :writes

        # @api private
        def initialize
          @reads = []
          @writes = []
        end

        # Record a read of a value path by the current rule
        #
        # @api private
        def record_read(path)
          reads << Read.new(current_rule, path.dup.freeze)
        end

        # Record a write of a context key by the current rule
        #
        # @api private
        def record_write(key)
          writes << Write.new(current_rule, key.to_sym)
        end

        # Value paths read by the given rule
        #
        # @return [Array<Array>]
        #
        # @api private
        def reads_for(rule)
          reads.select { |read| read.rule.equal?(rule) }.map(&:path).uniq
        end

        # The rule that last wrote the given context key
        #
        # @return [Rule, nil]
        #
        # @api private
        def writer_of(key)
          writes.reverse.find { |write| write.key == key }&.rule
        end
      end
    end
  end
end
