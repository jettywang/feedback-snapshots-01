# frozen_string_literal: true
# Extracted collaborator of the Semantic Logger appender handover protocol (see handover.rb).
module SemanticLogger
  module Handover
    # The linearization point of one switch, placed in the ordered processing chain.
    class Boundary
      attr_reader :number, :at, :monotonic, :entry_sequence_at_submit,
                  :entry_sequence_at_commit, :old_generation_id, :new_generation_id

      def initialize(number:, old_generation:, new_generation:, entry_sequence_at_submit:)
        @number                    = number
        @old_generation_id         = old_generation.id
        @new_generation_id         = new_generation.id
        @entry_sequence_at_submit  = entry_sequence_at_submit
        @at                        = Time.now
        @monotonic                 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def committed!(entry_sequence_at_commit)
        @entry_sequence_at_commit = entry_sequence_at_commit
      end

      def to_h
        {
          number: number, at: at, old_generation: old_generation_id, new_generation: new_generation_id,
          entry_sequence_at_submit: entry_sequence_at_submit,
          entry_sequence_at_commit: entry_sequence_at_commit
        }
      end
    end
  end
end
