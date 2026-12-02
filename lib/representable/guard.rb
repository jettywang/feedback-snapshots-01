# frozen_string_literal: true

module Representable
  # A request-scoped write authorizer used while parsing a document back into an object graph.
  #
  # The guard is handed to a representer through +user_options: {write_guard: ...}+ and is the
  # single place that decides whether a particular property is allowed to be written. Every
  # decision, granted or denied, is recorded in {#attempts} so the outcome stays reviewable after
  # deserialization - including when processing aborts on a denial.
  #
  # The +policy+ is any callable receiving one context hash and returning a boolean:
  #
  #   ->(context) { context[:property] != :admin }
  #
  # The context contains everything the policy needs to make a decision:
  #   +property+::   name of the property that is about to be written (Symbol)
  #   +input+::      the fragment read from the incoming document
  #   +target+::     the instance that would receive the value (existing or freshly built)
  #   +represented+:: the object currently being parsed
  #   +binding+::    the {Binding} driving this property
  #   +as+::         the key the fragment was read from
  #   +index+::      collection index, when parsing a collection item
  #   +guard+::      the guard itself, allowing stateful policies
  class Guard
    # One recorded write decision.
    Attempt = Struct.new(:property, :input, :target, :represented, :binding, :as, :index, :allowed, keyword_init: true) do
      def allowed?
        allowed
      end

      def denied?
        !allowed
      end
    end

    # Raised in strict mode (+allow_partial: false+) when the policy denies a write.
    class Denied < DeserializeError
      attr_reader :attempt

      def initialize(attempt)
        @attempt = attempt
        target_name = attempt.target ? attempt.target.class.name : "nil"
        super("Write to `#{attempt.property}` on #{target_name} was not permitted by the write guard.")
      end
    end

    attr_reader :attempts, :policy, :allow_partial

    # @param policy [#call] receives the context hash, returns true/false
    # @param allow_partial [Boolean] when true, denied writes are skipped and parsing continues;
    #   when false (default) the first denial raises {Denied}.
    def initialize(policy, allow_partial: false)
      @policy = policy
      @allow_partial = allow_partial
      @attempts = []
    end

    # Evaluate the policy for one pending write and record the decision.
    #
    # The policy is any callable receiving the context hash. It can be a lambda
    # (+->(ctx) { ctx[:property] != :admin }+) or any object responding to +#call+.
    #
    # @return [Representable::Guard::Attempt]
    # @raise [Representable::Guard::Denied] in strict mode when the policy denies the write.
    def review(options)
      binding = options[:binding]
      context = {
        property:   binding.name.to_sym,
        input:      options[:fragment],
        target:     options[:target],
        represented: options[:represented],
        binding:    binding,
        as:         options[:as],
        index:      options[:index],
        guard:      self
      }

      record(context, !!policy.call(context))
    end

    def granted
      attempts.reject(&:denied?)
    end

    def denied
      attempts.select(&:denied?)
    end

    private

    def record(context, allowed)
      Attempt.new(
        property:    context[:property],
        input:       context[:input],
        target:      context[:target],
        represented: context[:represented],
        binding:     context[:binding],
        as:          context[:as],
        index:       context[:index],
        allowed:     allowed
      ).tap do |attempt|
        @attempts << attempt
        raise Denied, attempt if !allowed && !allow_partial
      end
    end
  end
end
