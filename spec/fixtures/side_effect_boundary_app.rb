# frozen_string_literal: true

require 'rack/request'
require 'rack/utils'

module SideEffectBoundary
  class EventLog
    Entry = Struct.new(:name, :request_id, :data)

    def initialize
      @entries = []
      @next_request_id = 0
    end

    def next_request_id
      @next_request_id += 1
    end

    def record(name, request_id, data = nil)
      @entries << Entry.new(name, request_id, data)
    end

    def entries
      @entries.dup
    end

    def names
      @entries.map(&:name)
    end
  end

  class RequestRecorder
    def initialize(app, events)
      @app = app
      @events = events
    end

    def call(env)
      request_id = @events.next_request_id
      env['side_effect.request_id'] = request_id
      @events.record(:request_received, request_id,
        method: env['REQUEST_METHOD'],
        path: env['PATH_INFO'],
        query: env['QUERY_STRING'])

      status, headers, body = @app.call(env)
      @events.record(:response_finished, request_id, status: status)
      [status, headers, body]
    end
  end

  class ReplayGate
    LEDGER_PATH = '/ledger'

    def initialize(app, events)
      @app = app
      @events = events
    end

    def call(env)
      return @app.call(env) unless env['REQUEST_METHOD'] == 'POST' && env['PATH_INFO'] == LEDGER_PATH

      request = Rack::Request.new(env)
      return @app.call(env) if request.GET['replayed'] == '1'

      mode = request.GET['mode'] || 'commit'
      location = "#{LEDGER_PATH}?mode=#{Rack::Utils.escape(mode)}&replayed=1"
      @events.record(:method_preserving_redirect, env['side_effect.request_id'],
        status: 307, location: location)
      [307, { 'location' => location, 'content-length' => '0' }, []]
    end
  end

  class BodyAccessObserver
    def initialize(app, events)
      @app = app
      @events = events
    end

    def call(env)
      original = env['rack.input']
      env['rack.input'] = ObservedInput.new(original, @events, env['side_effect.request_id'])
      @app.call(env)
    ensure
      env['rack.input'] = original
    end

    class ObservedInput
      def initialize(input, events, request_id)
        @input = input
        @events = events
        @request_id = request_id
        @observed = false
      end

      def read(*args)
        observe
        @input.read(*args)
      end

      def gets(*args)
        observe
        @input.gets(*args)
      end

      def each(*args, &block)
        observe
        @input.each(*args, &block)
      end

      def rewind
        @input.rewind
      end

      def method_missing(name, *args, &block)
        @input.public_send(name, *args, &block)
      end

      def respond_to_missing?(name, include_private = false)
        @input.respond_to?(name, include_private) || super
      end

      private

      def observe
        return if @observed

        @observed = true
        @events.record(:body_read, @request_id)
      end
    end
  end

  class PolicyGuard
    def initialize(app, events)
      @app = app
      @events = events
    end

    def call(env)
      request_id = env['side_effect.request_id']
      mode = Rack::Request.new(env).GET['mode'] || 'commit'
      @events.record(:precheck, request_id, mode: mode)

      if mode == 'deny'
        @events.record(:precheck_rejected, request_id, reason: 'policy')
        return json_response(403, '{"decision":"denied","stage":"precheck"}')
      end

      @app.call(env)
    end

    private

    def json_response(status, body)
      [
        status,
        { 'content-type' => 'application/json', 'content-length' => body.bytesize.to_s },
        [body]
      ]
    end
  end

  class LedgerStore
    Entry = Struct.new(:id, :amount, :state)

    attr_reader :staged, :committed

    def initialize(events)
      @events = events
      @staged = {}
      @committed = {}
      @next_id = 0
    end

    def stage(request_id, amount:)
      entry = Entry.new("entry-#{@next_id += 1}", amount, :staged)
      @staged[request_id] = entry
      @events.record(:entry_staged, request_id, id: entry.id, amount: entry.amount)
      entry
    end

    def commit(request_id)
      entry = @staged.fetch(request_id)
      entry.state = :committed
      @committed[request_id] = entry
      @events.record(:entry_committed, request_id, id: entry.id)
      entry
    end

    def rollback(request_id)
      entry = @staged.fetch(request_id)
      entry.state = :rolled_back
      @events.record(:entry_rolled_back, request_id, id: entry.id)
      entry
    end

    def cleanup(request_id)
      entry = @staged.delete(request_id)
      @events.record(:staging_cleanup, request_id, id: entry&.id)
    end
  end

  class LedgerApp
    def initialize(store, events)
      @store = store
      @events = events
    end

    def call(env)
      request_id = env['side_effect.request_id']
      request = Rack::Request.new(env)
      params = request.POST
      @events.record(:body_parsed, request_id, amount: params['amount'])

      mode = request.GET['mode'] || 'commit'
      amount = Integer(params.fetch('amount'))

      if mode == 'rollback'
        @store.stage(request_id, amount: amount)
        @events.record(:business_check_failed, request_id, reason: 'insufficient_funds')
        @store.rollback(request_id)
        @store.cleanup(request_id)
        json_response(403, '{"decision":"denied","stage":"rolled_back"}')
      else
        @store.stage(request_id, amount: amount)
        @events.record(:business_check_passed, request_id)
        entry = @store.commit(request_id)
        @store.cleanup(request_id)
        json_response(201, %({"decision":"committed","entry_id":"#{entry.id}"}))
      end
    end

    private

    def json_response(status, body)
      [
        status,
        { 'content-type' => 'application/json', 'content-length' => body.bytesize.to_s },
        [body]
      ]
    end
  end
end
