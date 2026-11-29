# frozen_string_literal: true

module Dry
  module Validation
    module Classification
      # Traceable classification report for rule outputs and the rule context
      #
      # Built after rules run, from the reads/writes recorded by a
      # {Classification::Tracker}. Contains one {Classification::Entry} per
      # declared output and per context key written by a rule.
      #
      # @api public
      class Report
        include ::Enumerable

        # @return [Hash{Symbol => Entry}]
        #
        # @api public
        attr_reader :entries

        # Build a report from tracking data and declared levels
        #
        # @param tracker [Classification::Tracker]
        # @param input_levels [Hash{Array => Symbol}] declared input levels
        # @param output_levels [Hash{Symbol => Symbol}] declared output levels
        #
        # @return [Report]
        #
        # @api private
        def self.build(tracker:, input_levels:, output_levels:)
          names = output_levels.keys | tracker.writes.map(&:key)

          entries = names.to_h do |name|
            rule = tracker.writer_of(name)

            entry = Entry.new(
              output: name,
              declared: output_levels[name],
              rule_keys: rule ? rule.keys : EMPTY_ARRAY,
              reads: rule ? tracker.reads_for(rule) : EMPTY_ARRAY,
              input_levels: input_levels
            )

            [name, entry]
          end

          new(entries)
        end

        # @api private
        def initialize(entries)
          @entries = entries
        end

        # Return the entry for the given output name
        #
        # @return [Entry, nil]
        #
        # @api public
        def [](name)
          entries[name.to_sym]
        end

        # @api public
        def each(&)
          entries.each_value(&)
        end

        # Whether any output is marked as pending (待查)
        #
        # @return [Bool]
        #
        # @api public
        def pending?
          entries.values.any?(&:pending?)
        end

        # @return [Hash]
        #
        # @api public
        def to_h
          entries.transform_values(&:to_h)
        end
      end
    end
  end
end
