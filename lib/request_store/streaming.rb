require 'rack/body_proxy'

module RequestStore
  # Reusable lifecycle contract for streaming (lazily enumerated) Rack
  # bodies.
  #
  # A lease owns the store of a single response from the moment the app
  # returns its headers until the body is closed. While the lease is
  # open, every enumerated segment runs `with` the lease's own store, so
  # responses interleaved on the same worker thread each see the state
  # that was registered for them; the caller's state is handed back
  # after every segment, even when a segment fails. Finishing the lease
  # invalidates it: iterators kept around afterwards can no longer read
  # the registered values.
  #
  #   lease = RequestStore::Lease.begin!
  #   status, headers, body = app.call(env)
  #   [status, headers, lease.wrap(body)]
  class Lease
    # Starts a lease and installs a fresh store as the current one.
    def self.begin!
      new.install!
    end

    def initialize
      @store = {}
      @finished = false
    end

    # Makes this lease's store the current one and marks it active.
    def install!
      Thread.current[:request_store] = @store
      Thread.current[:request_store_active] = true
      self
    end

    # Runs one body segment with this lease's store, restoring the
    # caller's state afterwards — even when the segment raises. A
    # finished lease yields with an empty store, so stale iterators can
    # no longer read the registered values.
    def with
      previous_store  = Thread.current[:request_store]
      previous_active = Thread.current[:request_store_active]

      Thread.current[:request_store] = @finished ? {} : @store
      Thread.current[:request_store_active] = true

      yield
    ensure
      Thread.current[:request_store] = previous_store
      Thread.current[:request_store_active] = previous_active
    end

    # Ends the lifecycle: drops the registered values and, when this
    # lease's store is still the current one, resets the thread state.
    # Another in-progress response's state is left untouched.
    def finish!
      @finished = true
      @store.clear

      if Thread.current[:request_store].equal?(@store)
        RequestStore.end!
        RequestStore.clear!
      end

      self
    end

    def finished?
      @finished
    end

    # Wraps a Rack body so every enumerated segment runs `with` this
    # lease and `close` finishes it.
    def wrap(body)
      StreamingBody.new(body, self)
    end
  end

  # A Rack body proxy that applies a Lease to every enumeration of the
  # wrapped body.
  class StreamingBody < Rack::BodyProxy
    def initialize(body, lease)
      @lease = lease
      @streaming_body = body
      super(body) { lease.finish! }
    end

    def each(&block)
      return enum_for(:each) unless block_given?

      @lease.with { @streaming_body.each(&block) }
    end
  end
end
