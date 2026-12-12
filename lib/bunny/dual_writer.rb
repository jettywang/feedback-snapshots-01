# frozen_string_literal: true

module Bunny
  # Publishes every message to two independent RabbitMQ endpoints (for
  # example an old and a new cluster during a migration) using publisher
  # confirms, and reconciles confirmed messages against the broker queues
  # so that retention-driven evictions never leave a confirmed message
  # without a consumable copy.
  #
  # The publish path writes synchronously to the preferred healthy
  # endpoint only, so it costs what a single-endpoint client costs; the
  # peer endpoint is written by a paced background flusher. Endpoints
  # that are down or reject a write get their copy asynchronously via an
  # outbox, so a failing endpoint never blocks publishing. Both endpoints
  # stay online during the migration and a rollback can switch the
  # preferred endpoint at any time.
  #
  # Confirmed messages can be fetched exactly once by their business ID
  # via {#fetch}.
  class DualWriter
    # Raised when the confirmed-message registry is full of entries that
    # are neither fetched nor expired.
    class RegistryFull < StandardError; end

    DEFAULT_REGISTRY_CAPACITY  = 100_000
    DEFAULT_RECORD_TTL         = 3_600.0
    DEFAULT_RECONCILE_INTERVAL = 1.0
    DEFAULT_FLUSH_INTERVAL     = 0.02
    BUSY_INTERVAL              = 0.001

    ENDPOINT_BITS = { primary: 0b01, secondary: 0b10 }.freeze
    BOTH_ENDPOINTS = 0b11

    # A confirmed message returned by {DualWriter#fetch}.
    Message = Struct.new(:business_id, :payload, :properties, keyword_init: true)

    EMPTY_PROPERTIES = {}.freeze

    # Internal state tracked for one published message. Endpoint
    # membership sets are bitmasks over ENDPOINT_BITS to keep the publish
    # path allocation-light.
    class Record
      attr_reader :business_id, :payload, :properties, :created_at
      attr_accessor :fetched, :confirmed_mask, :present_mask, :enqueued_mask, :awaiting_mask

      def initialize(business_id, payload, properties, created_at)
        @business_id = business_id
        @payload = payload
        @properties = properties.empty? ? EMPTY_PROPERTIES : properties.freeze
        @created_at = created_at
        @fetched = false
        @confirmed_mask = 0
        @present_mask = 0
        @enqueued_mask = 0
        @awaiting_mask = 0
      end
    end

    # FIFO model of one retention-limited broker queue. Confirmed business
    # IDs enter in confirm order; once the model grows past the queue's
    # max-length, the broker has dropped the same IDs from the head.
    # Duplicate copies of one ID are counted so a single eviction does not
    # clear presence while another copy is still queued.
    class QueueModel
      def initialize
        @fifo = []
        @counts = Hash.new(0)
      end

      def push(business_id)
        @fifo << business_id
        @counts[business_id] += 1
      end

      def size
        @fifo.size
      end

      # Removes the oldest entry. Returns the business ID only when its
      # last queued copy is gone, nil otherwise.
      def shift
        business_id = @fifo.shift
        return nil if business_id.nil?

        @counts[business_id] -= 1
        if @counts[business_id] <= 0
          @counts.delete(business_id)
          business_id
        end
      end
    end

    # One RabbitMQ endpoint: a session, a publisher-confirms channel and
    # the queue shared with the other endpoint.
    class Endpoint
      attr_reader :name, :queue_name, :max_length

      def initialize(name, connection_options, queue_name, arguments, max_length)
        @name = name
        @connection_options = connection_options
        @queue_name = queue_name
        @arguments = arguments
        @max_length = max_length
        @pending = {}
        @mutex = Mutex.new
        @probe_mutex = Mutex.new
        @scratch_properties = { persistent: true }
      end

      def start(writer)
        @writer = writer
        @session = Bunny.new(@connection_options)
        @session.start
        @session.after_recovery_completed { recover! }
        @channel = @session.create_channel
        # No confirm callback: resolved sequence numbers are polled from
        # the channel's unconfirmed set so the broker reader thread never
        # runs writer code while holding the channel's confirm mutex.
        @channel.confirm_select
        @queue = @channel.queue(@queue_name, durable: true, arguments: @arguments)
        # Depth probes get their own channel so a slow broker response
        # never blocks the publish path.
        @probe_channel = @session.create_channel
        @probe_queue = @probe_channel.queue(@queue_name, durable: true, arguments: @arguments)
        self
      end

      def healthy?
        @session && @session.open? && @channel && @channel.open? ? true : false
      end

      def publish(record)
        @mutex.synchronize do
          seq = @channel.next_publish_seq_no
          @pending[seq] = record.business_id
          begin
            @channel.basic_publish(record.payload, "", @queue_name, publish_properties(record))
          rescue StandardError
            @pending.delete(seq)
            # The broker will never confirm a sequence number whose
            # publish failed; drop it so it cannot stall confirm polling.
            @channel.unconfirmed_set.delete(seq)
            raise
          end
        end
      end

      # Publishes a batch of records in one channel operation. Sequence
      # numbers are assigned consecutively from the channel's next
      # publish sequence number.
      def publish_batch(records)
        return publish(records.first) if records.size == 1

        @mutex.synchronize do
          start_seq = @channel.next_publish_seq_no
          records.each_with_index { |record, i| @pending[start_seq + i] = record.business_id }
          begin
            @channel.basic_publish_batch(
              records.map(&:payload), "", @queue_name,
              records.map { |record| build_properties(record) }
            )
          rescue StandardError
            unconfirmed = @channel.unconfirmed_set
            records.each_index do |i|
              @pending.delete(start_seq + i)
              unconfirmed.delete(start_seq + i)
            end
            raise
          end
        end
      end

      def depth
        @probe_mutex.synchronize { @probe_queue.message_count }
      end

      def pending_count
        @mutex.synchronize { @pending.size }
      end

      # Applies confirms for every pending sequence number that the broker
      # resolved since the previous poll. Every sequence number below the
      # channel's next publish sequence number has entered the unconfirmed
      # set at publish time, and confirms arrive in order, so pending
      # sequence numbers below the oldest unconfirmed one have been
      # resolved: they form a prefix of the pending ones. Called by the
      # writer's background worker.
      #
      # @return [Integer] Number of confirms applied
      def poll_confirms
        return 0 unless healthy?
        return 0 if @session.recovering_from_network_failure?

        limit = @channel.next_publish_seq_no
        oldest = oldest_unconfirmed
        return 0 if oldest == :unknown

        bound = oldest || limit
        confirmed = []
        nacked = []
        @mutex.synchronize do
          nacked_set = @channel.nacked_set
          nacked_seqs = []
          @pending.keys.each do |seq|
            break if seq >= bound

            business_id = @pending.delete(seq)
            if nacked_set.include?(seq)
              nacked << business_id
              nacked_seqs << seq
            else
              confirmed << business_id
            end
          end
          nacked_set.subtract(nacked_seqs) unless nacked_seqs.empty?
        end
        @writer.record_confirms(@name, confirmed) unless confirmed.empty?
        nacked.each { |business_id| @writer.record_nacked(@name, business_id) }
        confirmed.size + nacked.size
      end

      def close
        @session&.close
      end

      private

      # Records without user properties share one scratch hash per
      # endpoint; it is only read while the endpoint mutex is held and
      # basic_publish encodes synchronously, so nothing is retained.
      def publish_properties(record)
        props = record.properties
        if props.empty?
          @scratch_properties[:message_id] = record.business_id
          @scratch_properties[:timestamp] = record.created_at.to_i
          @scratch_properties
        else
          build_properties(record)
        end
      end

      def build_properties(record)
        props = record.properties
        merged = props.empty? ? {} : props.dup
        merged[:persistent] = true unless merged.key?(:persistent)
        merged[:message_id] = record.business_id
        merged[:timestamp] = record.created_at.to_i unless merged.key?(:timestamp)
        merged
      end

      # Oldest unconfirmed sequence number, nil when the broker has
      # confirmed everything, :unknown when a read race with the broker
      # reader thread could not be resolved on this poll.
      def oldest_unconfirmed
        attempts = 0
        begin
          @channel.unconfirmed_set.min
        rescue RuntimeError
          attempts += 1
          attempts < 3 ? retry : :unknown
        end
      end

      # Connection recovery drops every unconfirmed sequence number, so
      # republish anything that was in flight when the connection went
      # down.
      def recover!
        ids = @mutex.synchronize do
          values = @pending.values
          @pending.clear
          values
        end
        @channel.nacked_set.clear
        ids.each { |business_id| @writer.record_publish_lost(@name, business_id) }
      end
    end

    attr_reader :queue_name

    # @param primary [Hash, #publish] Connection options for the preferred
    #   endpoint, or an endpoint object (used by tests)
    # @param secondary [Hash, #publish] Connection options for the peer endpoint
    # @param queue [String] Queue declared with the same name on both endpoints
    # @param preferred_endpoint [Symbol] :primary or :secondary; publishes
    #   go to the preferred endpoint first and repairs prefer it
    # @param on_eviction [Proc] Called with (endpoint name, business ID)
    #   when reconciliation detects that the broker evicted a confirmed
    #   message
    def initialize(primary:, secondary:, queue:,
                   primary_arguments: {}, secondary_arguments: {},
                   primary_max_length: nil, secondary_max_length: nil,
                   preferred_endpoint: :primary,
                   registry_capacity: DEFAULT_REGISTRY_CAPACITY,
                   record_ttl: DEFAULT_RECORD_TTL,
                   reconcile_interval: DEFAULT_RECONCILE_INTERVAL,
                   flush_interval: DEFAULT_FLUSH_INTERVAL,
                   background: true,
                   on_eviction: nil,
                   logger: nil)
      @queue_name = queue
      @endpoints = {
        primary: build_endpoint(primary, :primary, primary_arguments, primary_max_length),
        secondary: build_endpoint(secondary, :secondary, secondary_arguments, secondary_max_length)
      }
      self.preferred_endpoint = preferred_endpoint
      @registry_capacity = registry_capacity
      @record_ttl = record_ttl
      @reconcile_interval = reconcile_interval
      @flush_interval = flush_interval
      @background = background
      @on_eviction = on_eviction
      @logger = logger

      @records = {}
      @records_mutex = Mutex.new
      @in_flight = 0
      @outbox = ::Queue.new
      @models = {}
      @enqueued_counts = Hash.new(0)
      @endpoints.each_value do |endpoint|
        @models[endpoint.name] = QueueModel.new unless endpoint.max_length.nil?
      end
      @stats = {
        published: 0, fetched: 0, nacked: 0, publish_errors: 0,
        evictions_detected: 0, republished: 0,
        confirmed: { primary: 0, secondary: 0 }
      }
      @stats_mutex = Mutex.new
      @repair_pending = false
      @sweep_due = false
      @last_sweep_at = monotonic_now
      @running = false
      @stop = false
    end

    def start
      @endpoints.each_value { |endpoint| endpoint.start(self) }
      @running = true
      start_background if @background
      self
    end

    # Publishes a message to both endpoints. Only the preferred healthy
    # endpoint is written synchronously, so the publish path costs what
    # a single-endpoint client costs; the peer endpoint gets its copy
    # from the background flusher. Endpoints that are down or reject the
    # write get their copy asynchronously via the outbox, so a failing
    # endpoint never blocks the publish path.
    #
    # @param business_id [String] Unique business ID, carried as message_id
    # @param properties [Hash] AMQP message properties (content_type, headers, ...)
    def publish(payload, business_id:, properties: EMPTY_PROPERTIES)
      raise "DualWriter is not running" unless @running

      record = Record.new(business_id, payload, properties, monotonic_now)
      register(record)

      target = preferred_healthy_endpoint || @endpoints[@preferred]
      begin
        target.publish(record)
      rescue StandardError
        bump { @stats[:publish_errors] += 1 }
        enqueue(target.name, record)
      end
      enqueue(peer_name(target.name), record)
      true
    end

    # Fetches a confirmed message by business ID. Every business ID can
    # be fetched at most once; later calls and unknown IDs return nil.
    #
    # @return [Message, nil]
    def fetch(business_id)
      record = @records_mutex.synchronize do
        found = @records[business_id]
        if found && !found.fetched
          found.fetched = true
          found
        end
      end
      return nil if record.nil?

      bump { @stats[:fetched] += 1 }
      @records_mutex.synchronize { @sweep_due = true }
      Message.new(business_id: record.business_id, payload: record.payload, properties: record.properties)
    end

    # @return [Boolean] true if the business ID was confirmed on at least one endpoint
    def confirmed?(business_id)
      process_confirms
      @records_mutex.synchronize do
        record = @records[business_id]
        record && record.confirmed_mask != 0 ? true : false
      end
    end

    # @return [Boolean] true if the business ID was confirmed on both endpoints
    def fully_confirmed?(business_id)
      process_confirms
      @records_mutex.synchronize do
        record = @records[business_id]
        record && record.confirmed_mask == BOTH_ENDPOINTS ? true : false
      end
    end

    # @return [Array<Symbol>, nil] Names of endpoints that currently hold
    #   a consumable copy, nil for unknown business IDs
    def present_on(business_id)
      process_confirms
      @records_mutex.synchronize do
        record = @records[business_id]
        record && mask_to_names(record.present_mask)
      end
    end

    def preferred_endpoint=(name)
      raise ArgumentError, "unknown endpoint: #{name.inspect}" unless @endpoints.key?(name)

      @preferred = name
      @endpoint_order = [@endpoints[@preferred], @endpoints[peer_name(@preferred)]]
    end

    # The healthy endpoint that serves the synchronous publish path;
    # falls back to the peer when the preferred endpoint is down.
    def preferred_healthy_endpoint
      preferred = @endpoints[@preferred]
      return preferred if preferred.healthy?

      peer = @endpoints[peer_name(@preferred)]
      peer if peer.healthy?
    end

    # Blocks until the outbox is empty and all publisher confirms
    # arrived.
    #
    # @return [Boolean] false on timeout
    def drain(timeout = 10.0)
      deadline = monotonic_now + timeout
      until drained?
        flush_once
        process_confirms
        break if monotonic_now >= deadline

        sleep 0.005
      end
      drained?
    end

    FLUSH_BATCH = 20

    # Publishes up to FLUSH_BATCH eligible outbox entries, grouped per
    # endpoint so each endpoint's share goes out as one batch. Entries
    # whose endpoint is unavailable stay queued.
    #
    # @return [Integer] Number of entries published
    def flush_once
      items = []
      FLUSH_BATCH.times do
        begin
          items << @outbox.pop(true)
        rescue ThreadError
          break
        end
      end
      return 0 if items.empty?

      published = 0
      items.group_by(&:first).each do |name, endpoint_items|
        records = []
        endpoint_items.each do |_, business_id|
          record = @records_mutex.synchronize { @records[business_id] }
          if record.nil? || record.fetched
            clear_enqueued(name, business_id)
          else
            records << record
          end
        end
        next if records.empty?

        endpoint = @endpoints[name]
        begin
          raise "endpoint #{name} is not healthy" unless endpoint.healthy?

          endpoint.publish_batch(records)
          records.each do |record|
            mark_awaiting(name, record)
            clear_enqueued(name, record.business_id)
            published += 1
          end
        rescue StandardError
          records.each { |record| @outbox << [name, record.business_id] }
        end
      end
      published
    end

    # Applies every confirm that arrived since the previous call.
    #
    # @return [Integer] Number of confirms applied
    def process_confirms
      applied = 0
      @endpoints.each_value { |endpoint| applied += endpoint.poll_confirms }
      applied
    end

    # Reconciles retention-limited endpoints with their broker queues
    # (externally removed messages look like evictions), republishes any
    # confirmed message that no longer has a consumable copy anywhere,
    # and sweeps fetched or expired registry entries.
    def reconcile_once
      process_confirms
      @endpoints.each_value { |endpoint| backstop_model(endpoint) }
      repair_missing_copies
      sweep_records
      self
    end

    def stats
      process_confirms
      snapshot = bump { @stats.dup }
      snapshot[:confirmed] = snapshot[:confirmed].dup
      snapshot[:registry_size] = @records_mutex.synchronize { @records.size }
      snapshot[:outbox_depth] = @outbox.length
      snapshot[:endpoints] = @endpoints.transform_values do |endpoint|
        model = @records_mutex.synchronize { @models[endpoint.name]&.size }
        { healthy: endpoint.healthy?, pending: endpoint.pending_count, tracked: model }
      end
      snapshot
    end

    def close
      @running = false
      @stop = true
      @worker&.join(5)
      @endpoints.each_value(&:close)
      self
    end

    # @private
    def record_confirmed(name, business_id)
      record_confirms(name, [business_id])
    end

    CONFIRM_APPLY_CHUNK = 10

    # @private
    def record_confirms(name, business_ids)
      bit = ENDPOINT_BITS.fetch(name)
      applied = 0
      business_ids.each_slice(CONFIRM_APPLY_CHUNK) do |slice|
        evicted = []
        @records_mutex.synchronize do
          model = @models[name]
          max_length = model && @endpoints[name].max_length
          slice.each do |business_id|
            record = @records[business_id]
            if record
              record.confirmed_mask |= bit
              record.present_mask |= bit
              record.awaiting_mask &= ~bit
              applied += 1
            end
            if model
              model.push(business_id)
              evicted << model.shift while model.size > max_length
            end
          end
        end
        evicted.compact.each { |id| apply_eviction(name, id) }
      end
      bump { @stats[:confirmed][name] += applied }
    end

    # @private
    def record_nacked(name, business_id)
      record = @records_mutex.synchronize do
        record = @records[business_id]
        record&.awaiting_mask &= ~ENDPOINT_BITS.fetch(name)
        record
      end
      bump { @stats[:nacked] += 1 }
      enqueue(name, record) if record
    end

    # @private
    def record_publish_lost(name, business_id)
      record = @records_mutex.synchronize do
        record = @records[business_id]
        record&.awaiting_mask &= ~ENDPOINT_BITS.fetch(name)
        record
      end
      enqueue(name, record) if record
    end

    private

    def build_endpoint(spec, name, arguments, max_length)
      return spec if spec.respond_to?(:publish)

      Endpoint.new(name, spec, @queue_name, arguments, max_length)
    end

    def peer_name(name)
      name == :primary ? :secondary : :primary
    end

    def mask_to_names(mask)
      ENDPOINT_BITS.each_with_object([]) do |(name, bit), names|
        names << name if (mask & bit) != 0
      end
    end

    def register(record)
      @records_mutex.synchronize do
        if @records.size >= @registry_capacity
          now = record.created_at
          @records.delete_if { |_, r| r.fetched || (now - r.created_at) > @record_ttl }
          raise RegistryFull, "confirmed-message registry is full (#{@registry_capacity})" if @records.size >= @registry_capacity
        end
        raise ArgumentError, "duplicate business ID: #{record.business_id}" if @records.key?(record.business_id)

        record.awaiting_mask = BOTH_ENDPOINTS
        @records[record.business_id] = record
        @stats[:published] += 1
      end
    end

    def enqueue(name, record)
      return if record.nil?

      bit = ENDPOINT_BITS.fetch(name)
      @records_mutex.synchronize do
        return if record.fetched

        record.awaiting_mask &= ~bit
        return if (record.enqueued_mask & bit) != 0

        record.enqueued_mask |= bit
        @in_flight += 1
        @enqueued_counts[name] += 1
      end
      @outbox << [name, record.business_id]
    end

    def clear_enqueued(name, business_id)
      bit = ENDPOINT_BITS.fetch(name)
      @records_mutex.synchronize do
        record = @records[business_id]
        if record && (record.enqueued_mask & bit) != 0
          record.enqueued_mask &= ~bit
          @in_flight -= 1
          @enqueued_counts[name] -= 1
        end
      end
    end

    def mark_awaiting(name, record)
      @records_mutex.synchronize { record.awaiting_mask |= ENDPOINT_BITS.fetch(name) }
    end

    def drained?
      @records_mutex.synchronize { @in_flight }.zero? &&
        @endpoints.values.all? { |endpoint| endpoint.pending_count.zero? }
    end

    # Messages removed from a retention-limited queue without going
    # through the writer (external consumers, TTL expiry) look like
    # evictions: the broker queue is shorter than the model, so drop the
    # difference from the model's head.
    def backstop_model(endpoint)
      model = @models[endpoint.name]
      return if model.nil? || !endpoint.healthy?

      actual = endpoint.depth
      evicted = @records_mutex.synchronize do
        shortage = model.size - actual
        next if shortage <= 0

        Array.new(shortage) { model.shift }
      end
      return if evicted.nil?

      evicted.compact.each { |id| apply_eviction(endpoint.name, id) }
    end

    def apply_eviction(name, business_id)
      bit = ENDPOINT_BITS.fetch(name)
      tracked = @records_mutex.synchronize do
        record = @records[business_id]
        if record && !record.fetched
          record.present_mask &= ~bit
          record
        end
      end
      return if tracked.nil?

      bump { @stats[:evictions_detected] += 1 }
      @records_mutex.synchronize { @repair_pending = true }
      @on_eviction&.call(name, business_id)
    end

    def repair_missing_copies
      candidates = @records_mutex.synchronize do
        next [] unless @repair_pending

        @repair_pending = false
        @records.values.select do |r|
          !r.fetched && r.confirmed_mask != 0 && r.present_mask == 0 &&
            r.enqueued_mask == 0 && r.awaiting_mask == 0
        end
      end
      candidates.each do |record|
        target = @records_mutex.synchronize { repair_target }
        break if target.nil?

        enqueue(target, record)
        bump { @stats[:republished] += 1 }
      end
    end

    # Must be called with @records_mutex held. Prefers the preferred
    # endpoint, and only considers endpoints whose queue model plus
    # in-flight repairs leave room within their retention limit.
    def repair_target
      @endpoint_order.find do |endpoint|
        next false unless endpoint.healthy?

        max_length = endpoint.max_length
        max_length.nil? || @models[endpoint.name].size + @enqueued_counts[endpoint.name] < max_length
      end&.name
    end

    SWEEP_INTERVAL = 60.0

    def sweep_records
      now = monotonic_now
      @records_mutex.synchronize do
        return unless @sweep_due || (now - @last_sweep_at) >= SWEEP_INTERVAL

        @sweep_due = false
        @last_sweep_at = now
        @records.delete_if { |_, r| r.fetched || (now - r.created_at) > @record_ttl }
      end
    end

    # The worker only drains the outbox and runs periodic
    # reconciliation. Confirm tracking is applied on demand (by
    # reconciliation, #drain and the state readers) so steady-state
    # publishing never shares a thread with confirm bookkeeping.
    def start_background
      @worker = Thread.new do
        last_reconcile_at = monotonic_now
        until @stop
          begin
            work = flush_once
            now = monotonic_now
            if now - last_reconcile_at >= @reconcile_interval
              last_reconcile_at = now
              reconcile_once
            end
          rescue StandardError => e
            @logger&.warn("dual writer background work failed: #{e.message}")
            work = 0
          end
          # Pace background work so the worker never monopolizes the GVL:
          # short naps while flushing, the flush interval when idle.
          sleep(work.to_i.zero? ? @flush_interval : BUSY_INTERVAL) unless @stop
        end
      end
    end

    def bump
      @stats_mutex.synchronize { yield }
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
