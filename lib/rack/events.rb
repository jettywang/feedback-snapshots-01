# frozen_string_literal: true

require_relative 'body_proxy'
require_relative 'request'
require_relative 'response'

module Rack
  ### This middleware provides hooks to certain places in the request /
  # response lifecycle.  This is so that middleware that don't need to filter
  # the response data can safely leave it alone and not have to send messages
  # down the traditional "rack stack".
  #
  # The events are:
  #
  # * on_start(request, response)
  #
  #   This event is sent at the start of the request, before the next
  #   middleware in the chain is called.  This method is called with a request
  #   object, and a response object.  Right now, the response object is always
  #   nil, but in the future it may actually be a real response object.
  #
  # * on_commit(request, response)
  #
  #   The response has been committed.  The application has returned, but the
  #   response has not been sent to the webserver yet.  This method is always
  #   called with a request object and the response object.  The response
  #   object is constructed from the rack triple that the application returned.
  #   Changes may still be made to the response object at this point.
  #
  # * on_send(request, response)
  #
  #   The webserver has started iterating over the response body, or has called
  #   the streaming body, and presumably has started sending data over the
  #   wire. This method is always called with a request object and the response
  #   object. The response object is constructed from the rack triple that the
  #   application returned.  Changes SHOULD NOT be made to the response object
  #   as the webserver has already started sending data.  Any mutations will
  #   likely result in an exception.
  #
  # * on_finish(request, response, outcome = nil)
  #
  #   The webserver has closed the response, and the request has reached its
  #   unique terminal state. The request and response object should both be
  #   read-only at this point.  The body MAY NOT be available on the response
  #   object as it may have been flushed to the socket.
  #
  #   The optional +outcome+ argument describes how the body transmission
  #   ended and is one of:
  #
  #   * +Rack::BodyProxy::TERMINAL_COMPLETE+ (+:complete+): the response
  #     body was consumed to its end before the body was closed, i.e. the
  #     full response was produced and accepted by the server.
  #   * +Rack::BodyProxy::TERMINAL_ABORTED+ (+:aborted+): the body was closed
  #     before it was fully consumed, for example because the client
  #     disconnected early, the server stopped iterating a slow stream, or
  #     writing the response raised an error.
  #   * +:error+: the application raised before returning a response body and
  #     +on_error+ was invoked.
  #
  #   Handlers that only declare +on_finish(request, response)+ continue to
  #   receive the classic two arguments; the outcome is also available as
  #   +response.terminal_state+ inside the callback. The notification is
  #   delivered exactly once per request, from the single idempotent body
  #   close transition.
  #
  # * on_error(request, response, error)
  #
  #   An exception has occurred in the application or an `on_commit` event.
  #   This method will get the request, the response (if available) and the
  #   exception that was raised.
  #
  # ## Order
  #
  # `on_start` is called on the handlers in the order that they were passed to
  # the constructor.  `on_commit`, on_send`, `on_finish`, and `on_error` are
  # called in the reverse order.  `on_finish` handlers are called inside an
  # `ensure` block, so they are guaranteed to be called even if something
  # raises an exception.  If something raises an exception in a `on_finish`
  # method, then nothing is guaranteed.

  class Events
    module Abstract
      def on_start(req, res)
      end

      def on_commit(req, res)
      end

      def on_send(req, res)
      end

      def on_finish(req, res, outcome = nil)
      end

      def on_error(req, res, e)
      end
    end

    class EventedBodyProxy < Rack::BodyProxy # :nodoc:
      attr_reader :request, :response

      def initialize(body, request, response, handlers, &block)
        super(body, &block)
        @request  = request
        @response = response
        @handlers = handlers
      end

      def each
        @handlers.reverse_each { |handler| handler.on_send request, response }
        super
      end

      def call(stream)
        @handlers.reverse_each { |handler| handler.on_send request, response }
        super
      end

      def respond_to?(method_name, include_all = false)
        case method_name
        when :each, :call
          @body.respond_to?(method_name, include_all)
        else
          super
        end
      end
    end

    class BufferedResponse < Rack::Response::Raw # :nodoc:
      attr_reader :body
      attr_accessor :terminal_state

      def initialize(status, headers, body)
        super(status, headers)
        @body = body
        @terminal_state = nil
      end

      def to_a; [status, headers, body]; end
    end

    def initialize(app, handlers)
      @app      = app
      @handlers = handlers
    end

    def call(env)
      request = make_request env
      on_start request, nil

      response = nil
      begin
        status, headers, body = @app.call request.env
        response = make_response status, headers, body
        on_commit request, response
      rescue StandardError => e
        on_error request, response, e
        finish_handlers request, response, :error
        raise
      end

      body = EventedBodyProxy.new(body, request, response, @handlers) do |outcome|
        response.terminal_state = outcome
        finish_handlers request, response, outcome
      end
      [response.status, response.headers, body]
    end

    private

    def on_error(request, response, e)
      @handlers.reverse_each { |handler| handler.on_error request, response, e }
    end

    def on_commit(request, response)
      @handlers.reverse_each { |handler| handler.on_commit request, response }
    end

    def on_start(request, response)
      @handlers.each { |handler| handler.on_start request, nil }
    end

    # Deliver the unique terminal notification to every handler in reverse
    # order. Handlers written for the classic two-argument
    # +on_finish(request, response)+ keep that calling convention; the
    # outcome is only passed to handlers that declare a third positional
    # parameter (or a splat).
    def finish_handlers(request, response, outcome)
      @handlers.reverse_each do |handler|
        method = handler.method(:on_finish)
        if handler_accepts_outcome?(method)
          handler.on_finish(request, response, outcome)
        else
          handler.on_finish(request, response)
        end
      end
    end

    def handler_accepts_outcome?(method)
      parameters = method.parameters
      return true if parameters.any? { |kind, _| kind == :rest }
      parameters.count { |kind, _| kind == :req || kind == :opt } >= 3
    end

    def make_request(env)
      Rack::Request.new env
    end

    def make_response(status, headers, body)
      BufferedResponse.new status, headers, body
    end
  end
end
