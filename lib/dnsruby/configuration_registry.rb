require 'dnsruby/transport_clock'

module Dnsruby
  # Holds the approved sequence of parser/option configurations and binds each
  # in-flight request to the exact snapshot approved when it started.
  #
  # A switch is built in two phases. #prepare validates and freezes a candidate
  # without touching the published configuration; #commit publishes a prepared
  # candidate atomically. Any failure before publication leaves the previous
  # snapshot in force, so requests admitted before the failed switch keep their
  # original identity and finish under their original options.
  #
  # Every request is recorded with the identity it was admitted under. The
  # ledger is retained after completion, which lets a request that finishes late
  # be audited against its own snapshot even after later switches.
  class ConfigurationRegistry
    # Raised when a candidate configuration cannot be prepared or an
    # unprepared/invalid candidate is offered for commit. The approved
    # configuration is never modified when this is raised.
    class RejectedConfiguration < ArgumentError; end

    # An immutable, frozen configuration with an auditable identity.
    Snapshot = Struct.new(:identity, :revision, :options, :approved_at) do
      def option(name)
        options.fetch(name)
      end
    end

    # A validated candidate waiting for atomic publication.
    PreparedConfiguration = Struct.new(:candidate_identity, :revision, :snapshot, :prepared_at)

    # One request and the identity it was admitted under. Retained after
    # completion so late completions remain attributable.
    RequestBinding = Struct.new(:request_id, :identity, :revision, :options,
      :admitted_at, :completed_at, :result) do
      def completed?
        !completed_at.nil?
      end
    end

    # Default validator: accept any mapping of options. Callers supply a block
    # to #prepare for parser-specific validation, or a default at construction.
    IDENTITY_VALIDATOR = ->(options) { options }

    # +initial_options+ becomes revision 1. +clock+ defaults to the monotonic
    # transport clock; tests may inject a controllable clock. +default_preparer+
    # is used by #prepare when no block is given.
    def initialize(initial_options, clock: TransportClock, default_preparer: IDENTITY_VALIDATOR)
      raise RejectedConfiguration, 'initial options must respond to #to_h' unless mapping?(initial_options)

      @clock = clock
      @default_preparer = default_preparer
      @mutex = Mutex.new
      @revision = 0
      @candidate_serial = 0
      @history = []
      @requests = {}
      @request_order = []
      @prepared = {}
      publish!(deep_duplicate(initial_options.to_h))
    end

    # The snapshot currently in force. New requests bind to this identity.
    def current
      @mutex.synchronize { @history.last }
    end

    def current_identity
      current.identity
    end

    # Every published snapshot, oldest first.
    def snapshots
      @mutex.synchronize { @history.dup }
    end

    def snapshot_for(identity)
      @mutex.synchronize do
        @history.find { |snapshot| snapshot.identity == identity } or
          raise RejectedConfiguration, "unknown configuration identity: #{identity.inspect}"
      end
    end

    def option_for(identity, name)
      snapshot_for(identity).option(name)
    end

    # Validate and freeze candidate options without changing the published
    # configuration. The block receives the candidate options and must return
    # the options to publish; raising rejects the candidate. Nothing visible to
    # other threads changes until #commit.
    def prepare(candidate_options, &block)
      raise RejectedConfiguration, 'candidate options must respond to #to_h' unless mapping?(candidate_options)

      options = deep_duplicate(candidate_options.to_h)
      validator = block || @default_preparer
      begin
        validated = validator.call(options)
      rescue RejectedConfiguration
        raise
      rescue StandardError => error
        raise RejectedConfiguration, "configuration preparation failed: #{error.message}"
      end
      raise RejectedConfiguration, 'preparer must return option mappings' unless mapping?(validated)

      snapshot, candidate_identity = @mutex.synchronize do
        @candidate_serial += 1
        candidate_identity = "cfg-#{@revision + 1}.candidate-#{@candidate_serial}"
        snapshot = Snapshot.new(candidate_identity, @revision + 1,
          deep_freeze(deep_duplicate(validated.to_h)), @clock.now).freeze
        @prepared[candidate_identity] = snapshot
        [snapshot, candidate_identity]
      end
      PreparedConfiguration.new(candidate_identity, snapshot.revision, snapshot, snapshot.approved_at)
    end

    # Publish a candidate returned by #prepare. Publication is atomic: readers
    # either see the complete previous snapshot or the complete new one.
    # Committing an unknown or already superseded candidate leaves the current
    # configuration untouched and raises RejectedConfiguration.
    def commit(prepared)
      prepared = prepared.snapshot if prepared.is_a?(PreparedConfiguration)
      unless prepared.is_a?(Snapshot)
        raise RejectedConfiguration, 'commit requires a prepared configuration'
      end

      @mutex.synchronize do
        stored = @prepared[prepared.identity]
        unless stored.equal?(prepared)
          raise RejectedConfiguration, 'unknown or expired prepared configuration'
        end
        raise RejectedConfiguration, 'prepared configuration is stale' unless prepared.revision == @revision + 1

        @prepared.delete(prepared.identity)
        @prepared.delete_if { |_identity, snapshot| snapshot.revision <= @revision }
        published = Snapshot.new("cfg-#{prepared.revision}", prepared.revision,
          prepared.options, @clock.now).freeze
        @history << published
        @revision = published.revision
        published
      end
    end

    # Convenience for synchronous switches: prepare then commit. Any failure
    # rejects the switch and returns control with the previous snapshot intact.
    def replace(candidate_options, &block)
      commit(prepare(candidate_options, &block))
    end

    # Bind a request to the snapshot currently approved. Options are snapshotted
    # so later mutation of the caller's hash or later switches cannot change what
    # this request runs under. Duplicate request ids are rejected.
    def admit_request(request_id)
      @mutex.synchronize do
        if @requests.key?(request_id)
          raise RejectedConfiguration, "request already admitted: #{request_id.inspect}"
        end

        snapshot = @history.last
        binding = RequestBinding.new(request_id, snapshot.identity, snapshot.revision,
          snapshot.options, @clock.now, nil, nil)
        @requests[request_id] = binding
        @request_order << request_id
        binding
      end
    end

    # Record completion against the identity the request started with, however
    # many switches happened in between. Returns the stored binding.
    def complete_request(request_id, result = nil)
      @mutex.synchronize do
        binding = @requests.fetch(request_id) do
          raise RejectedConfiguration, "unknown request: #{request_id.inspect}"
        end
        binding.completed_at = @clock.now
        binding.result = result
        binding
      end
    end

    def request_binding(request_id)
      @mutex.synchronize { @requests[request_id] }
    end

    def request_identity(request_id)
      request_binding(request_id)&.identity
    end

    # Options the request actually selected, captured at admission.
    def request_options(request_id)
      request_binding(request_id)&.options
    end

    # Full ledger in admission order, including completed requests.
    def request_bindings
      @mutex.synchronize { @request_order.map { |id| @requests[id] } }
    end

    # Requests still waiting for completion at the time of the call.
    def pending_requests
      request_bindings.reject(&:completed?)
    end

    private

    def mapping?(value)
      value.respond_to?(:to_h)
    end

    # Isolate candidate options from the caller's hash and from frozen snapshots.
    def deep_duplicate(value)
      case value
      when Hash
        value.each_with_object({}) { |(key, item), copy| copy[deep_duplicate(key)] = deep_duplicate(item) }
      when Array
        value.map { |item| deep_duplicate(item) }
      else
        value
      end
    end

    def deep_freeze(value)
      case value
      when Hash
        value.each { |key, item| deep_freeze(key); deep_freeze(item) }
      when Array
        value.each { |item| deep_freeze(item) }
      end
      value.freeze
    end

    def publish!(options)
      @revision += 1
      snapshot = Snapshot.new("cfg-#{@revision}", @revision, deep_freeze(options), @clock.now).freeze
      @history << snapshot
      snapshot
    end
  end
end
