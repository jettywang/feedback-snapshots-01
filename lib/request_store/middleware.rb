require 'rack/body_proxy'

# A middleware that ensures the RequestStore stays around until
# the last part of the body is rendered. This is useful when
# using streaming.
#
# Uses Rack::BodyProxy, adapted from Rack::Lock's usage of the
# same pattern.
#
# The middleware is re-entrant: when Rack applications are nested
# synchronously in the same process, each level begins its own RequestStore
# level and ends exactly that level.
#
# The outermost level keeps its store alive until the response body is fully
# rendered (streaming). A nested level cannot do the same, because the
# enclosing application keeps running after the inner call returns; it
# therefore ends as soon as the inner application returns or raises, restoring
# the enclosing store and active state immediately.

module RequestStore
  class Middleware
    def initialize(app)
      @app = app
    end

    def call(env)
      outer_level = RequestStore.depth.zero?
      RequestStore.begin!

      status, headers, body = @app.call(env)

      if outer_level
        body = Rack::BodyProxy.new(body) do
          RequestStore.end!
          RequestStore.clear!
        end
      else
        # The enclosing application resumes right after this returns, so the
        # nested level is ended synchronously instead of waiting for the outer
        # response body to close.
        RequestStore.end!
      end

      returned = true

      [status, headers, body]
    ensure
      # Reached only when @app.call raised. A nested level unwinds itself; the
      # outermost level additionally clears everything for the next request.
      RequestStore.end! unless returned
      RequestStore.clear! if outer_level && !returned
    end
  end
end
