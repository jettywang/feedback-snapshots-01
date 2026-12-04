# frozen_string_literal: true

module OpenFeature
  module SDK
    # Extension point for transaction-scoped evaluation context propagation
    # (OpenFeature specification 3.3).
    #
    # A propagator stores the evaluation context that identifies the current
    # transaction — for example an HTTP request or one Fiber request on a
    # worker — and the SDK reads it while building the merged evaluation
    # context for both flag evaluation and tracking.
    #
    # Custom propagators only need to implement {#set_transaction_context}
    # and {#get_transaction_context}. {#with_transaction_context} supplies a
    # nested, exception-safe scope on top of that contract: the previous
    # context is saved, the block runs with the new context, and the previous
    # context is restored when the block exits — including when the block
    # raises. Nested scopes (such as a temporary impersonation inside an
    # authenticated request) therefore never leak into the outer scope.
    module TransactionContextPropagator
      def set_transaction_context(evaluation_context)
        raise NotImplementedError
      end

      def get_transaction_context
        raise NotImplementedError
      end

      # Runs +block+ with +evaluation_context+ as the active transaction
      # context and restores the context that was active before the call when
      # the block exits, even if the block raises.
      #
      # @param evaluation_context [EvaluationContext, nil] the context for the scope;
      #   +nil+ clears the transaction context inside the scope
      # @yield [] evaluated with the new context active
      # @return [Object] the block's return value
      def with_transaction_context(evaluation_context, &block)
        previous_context = get_transaction_context
        set_transaction_context(evaluation_context)
        yield
      ensure
        set_transaction_context(previous_context)
      end
    end
  end
end
