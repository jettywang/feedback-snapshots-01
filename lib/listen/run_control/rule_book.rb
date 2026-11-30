# frozen_string_literal: true

module Listen
  module RunControl
    # An immutable snapshot of the include list. A new generation is published
    # every time the operator updates the watch rules, so any event accepted
    # before the change keeps carrying the generation it was judged against.
    class RuleGeneration
      attr_reader :number, :includes, :effective_at

      def initialize(number, includes, effective_at)
        @number = number
        @includes = Array(includes).dup.freeze
        @effective_at = effective_at
        freeze
      end

      # Mirrors Listen::Silencer#_only?: a file event is accepted only when its
      # relative path matches at least one of the include patterns. Directories
      # are always admitted (the silencer only narrows :file events).
      def accept?(relative_path, type)
        return true if type == :dir

        @includes.any? { |pattern| relative_path.to_s =~ pattern }
      end

      def id
        "g#{@number}"
      end
    end

    # Owns the ordered history of include-list generations. The current
    # generation is what checkpoint A (ingest) judges new events against; old
    # generations are retained so already-accepted events stay explainable and
    # so a drain/pause decision can name the rules an event belongs to.
    class RuleBook
      def initialize(initial_includes, clock:)
        @clock = clock
        @generations = [RuleGeneration.new(1, initial_includes, clock.now)]
      end

      def current
        @generations.last
      end

      def generation(number)
        @generations.find { |gen| gen.number == number }
      end

      # Publishes a new generation. Re-applying the exact same include list is a
      # no-op so callers cannot accidentally fragment batches with redundant
      # updates.
      def update(includes)
        normalized = Array(includes)
        return current if normalized == current.includes

        gen = RuleGeneration.new(current.number + 1, normalized, @clock.now)
        @generations << gen
        gen
      end
    end
  end
end
