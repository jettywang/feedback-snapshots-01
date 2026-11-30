# frozen_string_literal: true

module Listen
  # Audit keeps the evidence behind the deduplicated change lists that the
  # ordinary Listen callback receives.
  #
  # The regular callback only sees the final, squashed state (the `modified`,
  # `added` and `removed` arrays). When an editor saves a file it usually emits
  # a burst of low-level events (moves, adds, removes, modifications) which are
  # merged into a single entry. Audit records one {Fact} per final entry so a
  # configuration audit can answer "how was this `modified` produced?" instead
  # of only observing that the path happens to exist.
  #
  # Each fact binds the conclusion to:
  #
  # * +adapter+ - the adapter class that received the raw events,
  # * +root+    - the watched directory the events belong to,
  # * +events+  - the raw events in the order they were received (each tagged
  #   with its batch position),
  # * +basis+   - whether the conclusion follows from the event sequence alone
  #   (+:event_sequence+) or could only be reached by checking that the path
  #   currently exists on disk (+:existence+).
  #
  # Conclusions relying purely on final existence are flagged explicitly because
  # the event stream itself is ambiguous; reordering or dropping events would
  # lead to the same answer, so it must not be presented as hard evidence.
  class Audit
    # A single piece of evidence explaining one entry of the final change list.
    class Fact
      # @return [Symbol] the final change, one of +:modified+, +:added+,
      #   +:removed+
      attr_reader :change

      # @return [String] the path the conclusion applies to
      attr_reader :path

      # @return [String, nil] name of the adapter that produced the events
      attr_reader :adapter

      # @return [String, nil] the watched root the events belong to
      attr_reader :root

      # @return [Array<Hash>] the raw events, in reception order
      attr_reader :events

      # @return [Symbol] +:event_sequence+ when the events prove the change,
      #   +:existence+ when it was inferred from the path existing on disk
      attr_reader :basis

      # @return [Symbol, nil] the merge rule that turned the events into the
      #   final change, e.g. +:editor_rename+, +:add_remove_pair+
      attr_reader :rule

      def initialize(change:, path:, adapter: nil, root: nil, events: [],
                     basis: :event_sequence, rule: nil)
        @change = change
        @path = path
        @adapter = adapter
        @root = root
        @events = events
        @basis = basis
        @rule = rule
      end

      # @return [Boolean] true when the conclusion could not be proven from the
      #   event sequence and only reflects current filesystem existence
      def existence_based?
        @basis == :existence
      end

      def to_h
        {
          change: change,
          path: path,
          adapter: adapter,
          root: root,
          events: events,
          basis: basis,
          rule: rule,
          existence_based: existence_based?
        }
      end

      def ==(other)
        other.is_a?(self.class) && to_h == other.to_h
      end
      alias eql? ==

      def hash
        to_h.hash
      end

      def inspect
        "#<#{self.class.name} #{change.inspect} #{path.inspect} " \
          "basis=#{basis.inspect} events=#{events.size}>"
      end
    end

    def initialize(adapter: nil, root: nil)
      @adapter = adapter
      @root = root
      @facts = []
    end

    attr_reader :facts

    # Records evidence for a final change.
    #
    # @param (see Fact#initialize)
    # @return [Fact] the appended fact
    def record(change:, path:, events:, basis: :event_sequence, rule: nil)
      Fact.new(
        change: change,
        path: path,
        adapter: @adapter,
        root: @root,
        events: events,
        basis: basis,
        rule: rule
      ).tap { |fact| @facts << fact }
    end

    # @return [Array<Fact>] facts for a given final change (+:modified+, ...)
    def for_change(change)
      @facts.select { |fact| fact.change == change }
    end

    # @return [Array<Fact>] facts whose conclusion is only existence based
    def existence_based
      @facts.select(&:existence_based?)
    end

    def empty?
      @facts.empty?
    end
  end
end
