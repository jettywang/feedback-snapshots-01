# frozen_string_literal: true

module ReloadDrill
  # Raised by the injected first-round cleanup hook to simulate a cleanup
  # callback (e.g. metrics flush / session revoke) crashing mid-reload.
  class CleanupCallbackError < StandardError; end

  # Raised by GenerationGuard when a borrowed client belongs to a config
  # generation that is not the currently adopted one.
  class GenerationMismatch < StandardError; end

  # Raised when a drill invariant (no old-gen leak, no double close) is broken.
  class InvariantViolation < StandardError; end

  # Local stand-in for a network-backed client (Redis / Dalli / DB driver).
  #
  # Each instance is permanently tagged with the config generation it was
  # constructed from. +close!+ is idempotent and counts real close transitions,
  # so the drill can prove cleanup runs at most once per old object.
  class FakeClient
    attr_reader :id, :generation, :endpoint, :created_seq, :close_count, :use_count

    def initialize(id:, generation:, endpoint:, created_seq:, log:, scenario:)
      @id = id
      @generation = generation
      @endpoint = endpoint
      @created_seq = created_seq
      @log = log
      @scenario = scenario
      @open = true
      @close_count = 0
      @use_count = 0
      @close_mutex = Mutex.new
      log.event("CLIENT_FACTORY_CREATE", scenario: scenario, client_id: id,
                gen: generation, endpoint: endpoint, created_seq: created_seq)
    end

    # Simulates a real command against the fake backend. Recording the generation
    # on every use is what proves old objects never serve new jobs.
    def query(action)
      raise InvariantViolation, "client #{@id} (gen#{@generation}) used after close" if closed?

      @use_count += 1
      @log.event("CLIENT_USE", scenario: @scenario, client_id: @id,
                gen: @generation, action: action, use_no: @use_count, result: "OK")
      "fake-result(#{action})@#{@id}#gen#{@generation}"
    end

    # Performs the terminal close exactly once. Returns true when this call
    # actually transitioned the client from open to closed.
    def close!(reason: "unspecified", source: nil)
      performed = false
      @close_mutex.synchronize do
        if @open
          @open = false
          @close_count += 1
          performed = true
          @log.event("CLIENT_CLOSE", scenario: @scenario, client_id: @id,
                    gen: @generation, reason: reason, source: source,
                    close_count: @close_count)
        else
          @log.event("CLIENT_CLOSE_DUPLICATE_SKIP", scenario: @scenario,
                    client_id: @id, gen: @generation, reason: reason,
                    source: source, close_count: @close_count)
        end
      end
      performed
    end

    # The conventional cleanup callback shape: +pool.reload { |conn| conn.close }+.
    def close
      close!(reason: "cleanup-callback-close", source: "cleanup-block")
    end

    def closed?
      !@open
    end

    def open?
      @open
    end
  end

  # One immutable configuration generation (endpoint + version label).
  ConfigGeneration = Struct.new(:generation, :version, :endpoint, keyword_init: true)

  # Holds the currently adopted config generation. The pool factory reads this
  # pointer at construction time, so advancing it is what makes subsequently
  # created connections adopt the new configuration algebra.
  class ConfigSwitch
    attr_reader :history

    def initialize
      @mutex = Mutex.new
      @current = ConfigGeneration.new(
        generation: 1,
        version: "cfg-v1-old",
        endpoint: "old-config-db.local:5432"
      )
      @history = [@current]
    end

    def current
      @mutex.synchronize { @current }
    end

    def advance!(generation:, version:, endpoint:, log:, gate:, scenario: "-")
      @mutex.synchronize do
        previous = @current
        @current = ConfigGeneration.new(generation:, version:, endpoint:)
        @history << @current
        log.event("CONFIG_ADVANCE", scenario: scenario,
                  from_gen: previous.generation, to_gen: generation,
                  from_version: previous.version, to_version: version,
                  endpoint: endpoint, gate: gate)
        @current
      end
    end
  end

  # Authoritative inventory of every client the pool factory ever manufactured.
  # The TimedStack queue loses track of a connection as soon as the reload
  # cleanup pops it; this ledger is what lets recovery classify objects that
  # were dequeued but whose cleanup callback then failed.
  class ClientLedger
    def initialize(log:, id_prefix: "C", scenario: "-")
      @log = log
      @id_prefix = id_prefix
      @scenario = scenario
      @mutex = Mutex.new
      @clients = {}
      @seq = 0
    end

    def register(generation:, endpoint:)
      @mutex.synchronize do
        @seq += 1
        id = format("#{@id_prefix}-C-%03d", @seq)
        client = FakeClient.new(id:, generation:, endpoint:,
                                created_seq: @seq, log: @log, scenario: @scenario)
        @clients[id] = client
        client
      end
    end

    def all
      @mutex.synchronize { @clients.values.dup }
    end

    def by_generation(generation)
      all.select { |client| client.generation == generation }
    end

    def [](id)
      @mutex.synchronize { @clients[id] }
    end

    # Ledger-driven finalization. Idempotent: repeated calls never close twice.
    def finalize!(client, reason:, source:)
      return nil if client.nil?

      performed = client.close!(reason: reason, source: source)
      @log.event("LEDGER_FINALIZE", scenario: @scenario, client_id: client.id,
                gen: client.generation, source: source, reason: reason,
                close_performed: performed)
      performed
    end
  end

  # Tracks leases currently checked out by worker threads, keyed by client id.
  class LeaseRegistry
    def initialize(log:, scenario: "-")
      @log = log
      @scenario = scenario
      @mutex = Mutex.new
      @active = {}
    end

    def acquire(client, thread_name)
      @mutex.synchronize { @active[client.id] = thread_name }
      @log.event("LEASE_ACQUIRED", scenario: @scenario, client_id: client.id,
                gen: client.generation, thread: thread_name)
    end

    def release(client)
      @mutex.synchronize { @active.delete(client.id) }
      @log.event("LEASE_RELEASED_FROM_REGISTRY", scenario: @scenario,
                client_id: client.id, gen: client.generation)
    end

    def active?(client_id)
      @mutex.synchronize { @active.key?(client_id) }
    end

    def active_entries
      @mutex.synchronize { @active.dup }
    end
  end
end
