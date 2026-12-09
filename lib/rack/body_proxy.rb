# frozen_string_literal: true

module Rack
  # Proxy for response bodies allowing calling a block when
  # the response body is closed. The close callback runs exactly once per
  # proxy, and {#terminal_state} records whether the body was fully consumed
  # (+TERMINAL_COMPLETE+) or closed early (+TERMINAL_ABORTED+), so event
  # counting can give completion and client departure distinct terminal
  # states instead of treating every close as a finished response.
  class BodyProxy
    # The wrapped body was consumed to its end before +close+ was called:
    # every chunk was iterated and accepted by the server without an error.
    TERMINAL_COMPLETE = :complete

    # +close+ was reached before the wrapped body was fully consumed: the
    # client disconnected early, the server stopped iterating, or iterating
    # the body raised an error (for example a broken socket write).
    TERMINAL_ABORTED = :aborted

    # Set the response body to wrap, and the block to call when the
    # response has been fully sent.
    #
    # The block is normally called with no arguments, preserving the classic
    # close callback contract. If the block declares a parameter, it is
    # called with the terminal state ({#terminal_state}: +TERMINAL_COMPLETE+
    # or +TERMINAL_ABORTED+) so that callers can distinguish a fully sent
    # response from an early departure without wrapping the body again.
    def initialize(body, &block)
      @body = body
      @block = block
      @closed = false
      @consumed_to_end = false
      @terminal_state = nil
    end

    # Return whether the wrapped body responds to the method. The +each+ and
    # +call+ interfaces are reflected from the wrapped body so that servers
    # pick the same body protocol as they would without the proxy.
    def respond_to?(method_name, include_all = false)
      case method_name
      when :each, :call
        @body.respond_to?(method_name, include_all)
      else
        super
      end
    end

    # Return whether the wrapped body responds to the method.
    def respond_to_missing?(method_name, include_all = false)
      case method_name
      when :to_str
        false
      else
        super or @body.respond_to?(method_name, include_all)
      end
    end

    # Iterate the wrapped enumerable body. Completion is recorded only when
    # the iteration returns normally; an exception raised by the consumer
    # (such as a broken socket write) leaves the body marked as not fully
    # consumed so that {#close} reports +TERMINAL_ABORTED+.
    def each(&block)
      return enum_for(:each) unless block_given?
      @body.each(&block)
      @consumed_to_end = true
    end

    # Drive a wrapped streaming body. As with {#each}, normal return marks
    # the body as fully consumed; an exception leaves it uncompleted.
    def call(stream, &block)
      @body.call(stream, &block)
      @consumed_to_end = true
    end

    # If not already closed, close the wrapped body and
    # then call the block the proxy was initialized with.
    #
    # +close+ is idempotent: the close callback and the terminal state are
    # established exactly once, even if the server calls +close+ more than
    # once. The return value is kept as +nil+ for backwards compatibility.
    def close
      return if @closed
      @closed = true
      @terminal_state = @consumed_to_end ? TERMINAL_COMPLETE : TERMINAL_ABORTED
      begin
        @body.close if @body.respond_to?(:close)
      ensure
        call_close_callback
      end
    end

    # Whether the proxy is closed.  The proxy starts as not closed,
    # and becomes closed on the first call to close.
    def closed?
      @closed
    end

    # The unique terminal state of the response body once {#close} has run:
    # +TERMINAL_COMPLETE+ when the body was fully consumed,
    # +TERMINAL_ABORTED+ when it was closed early. Returns +nil+ while the
    # response is still in progress.
    attr_reader :terminal_state

    # Whether the body reached its terminal state as a complete transmission.
    def terminal_complete?
      @terminal_state == TERMINAL_COMPLETE
    end

    # Whether the body reached its terminal state through an early departure.
    def terminal_aborted?
      @terminal_state == TERMINAL_ABORTED
    end

    # Delegate missing methods to the wrapped body.
    def method_missing(method_name, ...)
      case method_name
      when :to_str
        super
      when :to_ary
        begin
          result = @body.__send__(method_name, ...)
          @consumed_to_end = true
          result
        ensure
          close
        end
      else
        @body.__send__(method_name, ...)
      end
    end

    private

    def call_close_callback
      if callback_accepts_terminal_state?
        @block.call(@terminal_state)
      else
        @block.call
      end
    end

    def callback_accepts_terminal_state?
      @block.parameters.any? { |type, _| %i[req opt rest].include?(type) }
    end
  end
end
