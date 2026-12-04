# frozen_string_literal: true

module OpenFeature
  module SDK
    # Stores the transaction evaluation context for the current execution
    # context.
    #
    # The outer map lives on the current Thread under {THREAD_KEY} and is keyed
    # by propagator instance, so separate SDK APIs (each with its own
    # propagator) never share a context (spec 1.8.2), while resetting the key
    # — as request middleware does between requests — clears every propagator.
    # Weak keys let discarded propagators be collected.
    #
    # Inside each propagator, {FiberScopeState} keeps one stack of scope frames
    # per Fiber. Two interleaved Fiber requests on one worker therefore have
    # independent identity stacks, and a nested impersonation scope restores
    # the outer frame when it exits, including after an exception.
    class ThreadLocalTransactionContextPropagator
      include TransactionContextPropagator

      THREAD_KEY = :openfeature_transaction_context

      def set_transaction_context(evaluation_context)
        scope_state.assign(evaluation_context)
      end

      def get_transaction_context
        map = Thread.current[THREAD_KEY]
        return nil unless map.is_a?(ObjectSpace::WeakKeyMap)

        map[self]&.current
      end

      # Enters a nested transaction scope. The context is pushed as a new frame
      # for the current Fiber and the previous frame becomes visible again when
      # the block exits; the frame is popped in +ensure+, so a failure inside
      # the scope (e.g. a rejected impersonation) still restores the outer
      # identity.
      def with_transaction_context(evaluation_context, &block)
        scope_state.with_scope(evaluation_context, &block)
      end

      private

      def scope_state
        map = Thread.current[THREAD_KEY]
        unless map.is_a?(ObjectSpace::WeakKeyMap)
          map = ObjectSpace::WeakKeyMap.new
          Thread.current[THREAD_KEY] = map
        end
        map[self] ||= FiberScopeState.new
      end

      # One stack of context frames per Fiber for a single propagator. The
      # per-Fiber map uses weak keys so finished Fibers do not pin their
      # stacks; the stack itself holds the active {EvaluationContext} frames.
      class FiberScopeState
        def initialize
          @stacks = ObjectSpace::WeakKeyMap.new
        end

        def current
          stack = @stacks[Fiber.current]
          stack&.last
        end

        # Imperative assignment (the middleware-style API): +nil+ clears the
        # current Fiber's transaction slot; otherwise the active frame is
        # replaced, or a base frame is created when no scope is open.
        def assign(evaluation_context)
          if evaluation_context.nil?
            @stacks.delete(Fiber.current)
          else
            stack = @stacks[Fiber.current] ||= []
            if stack.empty?
              stack << evaluation_context
            else
              stack[-1] = evaluation_context
            end
          end
          evaluation_context
        end

        def with_scope(evaluation_context)
          stack = @stacks[Fiber.current] ||= []
          stack.push(evaluation_context)
          yield
        ensure
          stack.pop
          @stacks.delete(Fiber.current) if stack.empty?
        end
      end
    end
  end
end
