require 'request_store/streaming'

# A middleware that ensures the RequestStore stays around until
# the last part of the body is rendered. This is useful when
# using streaming.
#
# Each request runs under its own RequestStore::Lease, so streaming
# bodies interleaved on the same worker thread keep seeing the state
# registered for their own response.

module RequestStore
  class Middleware
    def initialize(app)
      @app = app
    end

    def call(env)
      lease = RequestStore::Lease.begin!

      status, headers, body = @app.call(env)

      response = [status, headers, lease.wrap(body)]

      returned = true

      response
    ensure
      lease.finish! if lease && !returned
    end
  end
end
