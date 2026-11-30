# frozen_string_literal: true

require 'request_store'

module LogRuntime
  # Rack middleware that pins the active logging Snapshot for the lifetime of
  # exactly one request.
  #
  # The snapshot reference is read a single time, before the app is invoked, and
  # stashed in RequestStore. Every downstream logger consults that pinned value.
  # A configuration swap that happens while the request is being processed
  # cannot change which pipeline it uses: the request keeps the snapshot it
  # entered with until its body is fully closed.
  class Middleware
    SNAPSHOT_KEY = :log_runtime_snapshot
    ENTERED_GENERATION_KEY = :log_runtime_entered_generation

    def initialize(app, manager)
      @app = app
      @manager = manager
    end

    def call(env)
      snapshot = @manager.snapshot
      RequestStore.store[SNAPSHOT_KEY] = snapshot
      RequestStore.store[ENTERED_GENERATION_KEY] = snapshot.generation
      env[ENTERED_GENERATION_KEY.to_s.upcase] = snapshot.generation

      status, headers, body = @app.call(env)

      [status, headers, body]
    ensure
      # Keep the snapshot reachable until the body closes; RequestStore's own
      # middleware clears the store after the BodyProxy finishes.
    end

    class << self
      def current_snapshot
        RequestStore.store[SNAPSHOT_KEY]
      end

      def entered_generation
        RequestStore.store[ENTERED_GENERATION_KEY]
      end
    end
  end
end
