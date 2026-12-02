# frozen_string_literal: true
# Extracted collaborator of the Semantic Logger appender handover protocol (see handover.rb).
module SemanticLogger
  module Handover
    # Result of a `Switch#replace!` call. On failure `#ok?` is false, `stage` names the protocol
    # stage that failed (`:prepare` or `:fence`), and the old generation remains the active one.
    class Outcome
      attr_reader :ok, :stage, :error, :boundary, :old_generation, :current_generation

      def initialize(ok:, stage: nil, error: nil, boundary: nil, old_generation: nil, current_generation: nil)
        @ok                = ok
        @stage             = stage
        @error             = error
        @boundary          = boundary
        @old_generation    = old_generation
        @current_generation = current_generation
      end

      def ok?
        @ok
      end

      def success?
        @ok
      end

      def failed?
        !@ok
      end

      def to_h
        {
          ok: ok, stage: stage, error_class: error&.class&.name, message: error&.message,
          boundary: boundary&.to_h, old_generation: old_generation&.to_h,
          current_generation: current_generation&.to_h
        }
      end
    end
  end
end
