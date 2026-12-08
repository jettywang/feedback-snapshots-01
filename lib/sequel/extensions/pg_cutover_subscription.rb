# frozen-string-literal: true
#
# The pg_cutover_subscription extension provides a cutover-safe
# subscription to PostgreSQL LISTEN/NOTIFY streams when the notification
# source moves from one PostgreSQL instance to another (database
# decommissioning / migration).
#
# The failure mode it addresses is structural:
#
# * PostgreSQL only delivers a NOTIFY after the emitting transaction
#   commits.  A transaction that is still open on the old instance while
#   the subscriber switches to the new instance therefore contributes an
#   "old tail" event that a simple reconnect can miss.
# * LISTEN is scoped to a single database session.  Closing the old listener
#   before the old tail transaction commits drops its notification.
# * Two independent instances have independent sequence spaces.  Merging
#   two raw NOTIFY streams without a durable per-source event log makes
#   ordering gaps and duplicate/lost events undetectable.
#
# The extension implements the safe pattern:
#
# * Every state change is inserted into an append-only event log with a
#   unique per-source sequence number and NOTIFY is emitted in the same
#   transaction, so rolled-back transactions leave neither a row nor a
#   notification.
# * One independent listener thread (and therefore one LISTEN session) is
#   kept per source for the whole cutover; the old source is drained only
#   after its tail transaction has committed and been reconciled.
# * Incoming notifications are deduplicated by the unique (source, seq)
#   and reconciled against the durable log, so a lost notification or a
#   sequence number assigned before a long transaction commits cannot
#   create a gap.
# * Every delivered event can be recorded as an acknowledgement receipt
#   (notification_receipts), giving writers a durable confirmation that
#   the boundary change was processed.
# * Sources are stopped cooperatively (the listen loop's timeout tick
#   throws :stop), the LISTEN session runs UNLISTEN and drains queued
#   notifications, listener threads are joined and their connections are
#   disconnected, so no old listener connection is left behind.
#
# Basic usage:
#
#   Sequel.extension :pg_cutover_subscription
#
#   subscription = Sequel::Postgres::CutoverSubscription.new(
#     :sources => {
#       :old => "postgres://lab:lab@old.example:5432/lab",
#       :new => "postgres://lab:lab@new.example:5432/lab",
#     },
#     :channel => 'state_events',
#     :handler => lambda { |event| process_state_change(event) }
#   )
#   subscription.start!
#   subscription.wait_ready!
#
#   # ... coordinate the cutover: arm the reload barrier, release the old
#   # tail transaction, wait for the boundary receipts ...
#
#   subscription.wait_for_event(:old, 'old-final-change', :timeout => 30)
#   subscription.drain_source!(:old)
#   subscription.stop_source!(:old)
#   subscription.shutdown!
#
# The Database helper methods (registered when the extension is loaded via
# DB.extension :pg_cutover_subscription) create the tables and publish the
# atomic insert+NOTIFY pattern:
#
#   DB.extension :pg_cutover_subscription
#   DB.create_cutover_tables
#   DB.publish_notification_event('order-42', :source => 'old')
#
# Requirements: PostgreSQL 9.0+ and the pg driver, the same as
# Database#listen.

require 'json'

module Sequel
  module Postgres
    # Wire protocol and schema constants shared by the subscription and the
    # publishing side.  The NOTIFY payload is a small JSON document; the
    # durable event log is the source of truth for reconciliation.
    module CutoverProtocol
      PROTOCOL_VERSION = 1
      DEFAULT_CHANNEL = 'state_events'
      LOG_TABLE = :state_events
      RECEIPT_TABLE = :notification_receipts

      # Encode a NOTIFY payload.  +seq+ is the unique per-source sequence
      # assigned to the durable log row.  +t0+ is an optional monotonic
      # timestamp taken on the writer immediately before commit, used for
      # arrival-latency measurement in the cutover exercise.
      def self.encode(source:, seq:, key:, channel:, t0: nil, extra: nil)
        payload = {
          'v' => PROTOCOL_VERSION,
          's' => source.to_s,
          'q' => seq.to_i,
          'k' => key.to_s,
          'c' => channel.to_s
        }
        payload['t0'] = t0 if t0
        if extra.is_a?(Hash)
          extra.each { |k, v| payload[k.to_s] = v unless payload.key?(k.to_s) }
        end
        JSON.generate(payload)
      end

      # Decode and validate a NOTIFY payload, returning the parsed Hash.
      def self.decode(payload)
        data = JSON.parse(payload)
        unless data.is_a?(Hash) && data['v'] == PROTOCOL_VERSION
          raise ArgumentError, "unsupported cutover notification payload: #{payload.inspect}"
        end
        data
      rescue JSON::ParserError => e
        raise ArgumentError, "invalid cutover notification payload: #{e.message}"
      end
    end

    # A single normalized state event delivered by a CutoverSubscription.
    class CutoverEvent
      attr_reader :source, :seq, :key, :channel, :payload, :row, :origin,
                  :received_at, :latency_ms, :listener_pid

      def initialize(source:, seq:, key:, channel:, payload:, row:, origin:,
                     received_at:, latency_ms: nil, listener_pid: nil)
        @source = source.to_sym
        @seq = seq.to_i
        @key = key.to_s
        @channel = channel.to_s
        @payload = payload
        @row = row
        @origin = origin.to_sym
        @received_at = received_at
        @latency_ms = latency_ms
        @listener_pid = listener_pid
      end

      # Parsed NOTIFY payload (a Hash) when the event arrived via NOTIFY,
      # otherwise nil.
      def payload_data
        @payload_data ||= begin
          if @payload.is_a?(String) && !@payload.empty?
            CutoverProtocol.decode(@payload)
          elsif @payload.is_a?(Hash)
            @payload
          end
        rescue ArgumentError
          nil
        end
      end

      def to_h
        {
          :source => @source, :seq => @seq, :key => @key, :channel => @channel,
          :origin => @origin, :received_at => @received_at,
          :latency_ms => @latency_ms, :listener_pid => @listener_pid,
          :payload => payload_data, :row => @row
        }
      end
    end

    # Coordinates one independent LISTEN/NOTIFY subscription per source
    # database, with durable-log reconciliation, unique-sequence dedupe,
    # acknowledgement receipts and cooperative drain/shutdown.
    #
    # Sources are given as a Hash of +name => spec+, where +spec+ is either
    # a Sequel::Postgres::Database instance (the caller retains ownership
    # and must disconnect it) or a connection string/Hash passed to
    # Sequel.connect (the subscription owns the Database and disconnects it
    # when the source is stopped).
    class CutoverSubscription
      # Internal per-source state.  Delivery for a source is serialized on
      # +mutex+ so that the listener thread and a drain/reconcile running on
      # another thread cannot interleave or double-deliver.
      class SourceState
        attr_reader :name, :db, :delivered_seqs, :delivered_keys, :order,
                    :events, :stats, :handler_errors
        attr_accessor :owned, :stopping, :stopped, :thread, :listener_pid,
                      :error, :scan_seq, :last_reconcile_at, :ready_pid

        def initialize(name, db, owned)
          @name = name.to_sym
          @db = db
          @owned = owned
          @stopping = false
          @thread = nil
          @listener_pid = nil
          @ready_pid = nil
          @error = nil
          @scan_seq = nil
          @last_reconcile_at = nil
          @delivered_seqs = Set.new
          @delivered_keys = Set.new
          @order = []
          @events = []
          @stats = Hash.new(0)
          @handler_errors = []
          @mutex = Mutex.new
          @cond = ConditionVariable.new
        end

        def synchronize(&block)
          @mutex.synchronize(&block)
        end

        def broadcast
          @mutex.synchronize { @cond.broadcast }
        end

        # Wait until an event with +key+ has been delivered.  Returns the
        # CutoverEvent or nil on timeout.
        def wait_for_key(key, timeout, clock)
          deadline = clock.call + timeout
          @mutex.synchronize do
            while !@delivered_keys.include?(key.to_s)
              remaining = deadline - clock.call
              return nil if remaining <= 0
              @cond.wait(@mutex, remaining)
            end
            @events.find { |event| event.key == key.to_s }
          end
        end

        # Wait until the LISTEN after_listen callback recorded a backend pid.
        def wait_ready(timeout, clock)
          deadline = clock.call + timeout
          @mutex.synchronize do
            while @ready_pid.nil?
              remaining = deadline - clock.call
              return false if remaining <= 0
              @cond.wait(@mutex, remaining)
            end
            true
          end
        end
      end

      attr_reader :channel, :log_table, :receipt_table, :subscriber_id,
                  :sources, :handler, :reconcile_interval, :listener_timeout,
                  :ready_timeout, :drain_settle, :clock, :logger

      def initialize(sources:, channel: CutoverProtocol::DEFAULT_CHANNEL,
                     log_table: CutoverProtocol::LOG_TABLE,
                     receipt_table: CutoverProtocol::RECEIPT_TABLE,
                     subscriber_id: nil, handler: nil, ensure_tables: true,
                     write_receipts: true, reconcile_interval: 0.25,
                     listener_timeout: 0.2, ready_timeout: 15,
                     drain_settle: 0.35, clock: nil, logger: nil,
                     connect_options: OPTS)
        raise Sequel::Error, 'CutoverSubscription requires at least one source' if sources.nil? || sources.empty?
        @channel = channel.to_s
        @log_table = log_table
        @receipt_table = receipt_table
        @subscriber_id = subscriber_id || "sequel-cutover-#{Process.pid}-#{Thread.current.object_id.to_s(36)}"
        @handler = handler
        @ensure_tables = ensure_tables
        @write_receipts = write_receipts
        @reconcile_interval = reconcile_interval.to_f
        @listener_timeout = listener_timeout.to_f
        @ready_timeout = ready_timeout.to_f
        @drain_settle = drain_settle.to_f
        @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @logger = logger
        @connect_options = connect_options
        @queue = Queue.new if handler.nil?
        @sources = {}
        sources.each do |name, spec|
          source_name = name.to_sym
          db, owned = resolve_database(spec, source_name)
          @sources[source_name] = SourceState.new(source_name, db, owned)
        end
        @started = false
        @shutdown_called = false
      end

      # Create the subscription and start every source listener.  Blocks
      # until every LISTEN session is installed (or raises on timeout).
      def start!
        raise Sequel::Error, 'CutoverSubscription already started' if @started
        @started = true
        @sources.each_value do |state|
          ensure_schema(state) if @ensure_tables
          state.thread = Thread.new { run_source(state) }
          state.thread.name = "sequel-cutover-#{state.name}" if state.thread.respond_to?(:name=)
        end
        wait_ready!
        self
      end

      # Start a subscription and return it.
      def self.start(attributes = OPTS, &block)
        attributes = block_given? ? attributes.merge(:handler => block) : attributes
        new(attributes).tap(&:start!)
      end

      # Wait until all source listener sessions have issued LISTEN.
      def wait_ready!(timeout: @ready_timeout)
        @sources.each_value do |state|
          if state.thread && !state.thread.alive?
            raise Sequel::Error, "cutover listener for source #{state.name} exited: #{state.error&.class}: #{state.error&.message}"
          end
          unless state.wait_ready(timeout, @clock)
            raise Sequel::Error, "timed out waiting for LISTEN on source #{state.name}"
          end
        end
        true
      end

      def ready?(source)
        state = source_state(source)
        !state.ready_pid.nil? && state.thread&.alive?
      end

      # The listener backend pid captured from the underlying PG connection
      # immediately after LISTEN (useful for precise connection cleanup
      # verification).
      def listener_pid(source)
        source_state(source).listener_pid
      end

      # Delivered event keys in handler/delivery order for one source.
      def order(source)
        source_state(source).order.dup
      end

      # All delivered CutoverEvents for one source.
      def events(source)
        source_state(source).events.dup
      end

      # Per-source counters and the delivered sequence set.
      def report
        result = {}
        @sources.each do |name, state|
          result[name] = {
            :listener_pid => state.listener_pid,
            :thread_alive => state.thread&.alive?,
            :stopping => state.stopping,
            :delivered => state.events.size,
            :keys => state.order.dup,
            :seqs => state.delivered_seqs.to_a.sort,
            :stats => state.stats.dup,
            :handler_errors => state.handler_errors.map { |e| "#{e.class}: #{e.message}" },
            :last_error => state.error ? "#{state.error.class}: #{state.error.message}" : nil
          }
        end
        result
      end

      # Block until an event with +key+ has been delivered from +source+.
      def wait_for_event(source, key, timeout: 30)
        state = source_state(source)
        event = state.wait_for_key(key, timeout, @clock)
        raise Sequel::Error, "timed out waiting for event #{key.inspect} on source #{source}" if event.nil?
        event
      end

      # Non-raising variant of #wait_for_event.
      def find_event(source, key, timeout: 30)
        source_state(source).wait_for_key(key, timeout, @clock)
      end

      # Wait for this subscription's acknowledgement receipt row for the
      # given boundary event.
      def wait_for_receipt(source, key, timeout: 20)
        state = source_state(source)
        deadline = @clock.call + timeout
        loop do
          row = receipt_row(source, key)
          return row if row
          sleep(0.05)
          return nil if @clock.call >= deadline
        end
      end

      def receipt_row(source, key)
        state = source_state(source)
        return nil unless @receipt_table
        state.db[@receipt_table].where(
          :subscriber_id => @subscriber_id,
          :source => state.name.to_s,
          :event_key => key.to_s
        ).first
      end

      # Run a full comparison of the durable log for +source+ against the
      # delivered set and deliver any missing rows.  This is the cutover
      # barrier used before retiring a source: after the writers for that
      # source have stopped, the comparison is stable and closes any tail
      # that a lost notification or a late-committing long transaction
      # could otherwise leave unprocessed.
      def reconcile_full!(source)
        state = source_state(source)
        rows = state.db[@log_table].order(:seq).all
        missing = []
        state.synchronize do
          rows.each do |row|
            next if state.delivered_seqs.include?(row[:seq].to_i)
            missing << row
          end
        end
        missing.each { |row| emit(state, row, :reconcile) }
        missing.size
      end

      # Drain +source+: repeatedly reconcile the full log until every
      # committed row has been delivered and a settle window passes with no
      # new rows.  Returns a Hash with committed/delivered/missing counts.
      def drain_source!(source, timeout: 30)
        state = source_state(source)
        deadline = @clock.call + timeout
        loop do
          reconcile_full!(state.name)
          sleep(@drain_settle)
          rows = state.db[@log_table].order(:seq).all
          missing = undelivered_rows(state, rows)
          if missing.empty?
            return {
              :source => state.name,
              :committed => rows.size,
              :delivered => state.events.size,
              :missing => 0,
              :order => state.order.dup
            }
          end
          if @clock.call >= deadline
            raise Sequel::Error, "drain of source #{state.name} timed out with #{missing.size} undelivered rows: #{missing.map { |r| r[:event_key] }.inspect}"
          end
          sleep(0.1)
        end
      end

      def undelivered_rows(state, rows)
        state.synchronize { rows.reject { |row| state.delivered_seqs.include?(row[:seq].to_i) } }
      end

      # Cooperatively stop the listener thread for +source+, run the
      # adapter's UNLISTEN/drain cleanup via Database#listen's ensure block,
      # join the thread, and disconnect an owned Database.  The listener
      # backend is therefore fully gone when this returns.
      def stop_source!(source, timeout: 10)
        state = source_state(source)
        state.stopping = true
        thread = state.thread
        if thread && thread != Thread.current
          thread.join(timeout)
          if thread.alive?
            raise Sequel::Error, "listener thread for source #{state.name} did not stop within #{timeout}s"
          end
        end
        if state.owned
          begin
            state.db.disconnect
          rescue => e
            log_warn("disconnect #{state.name} failed: #{e.class}: #{e.message}")
          end
        end
        state.stopped = true
        true
      end

      # Stop and disconnect every source (idempotent).
      def shutdown!(timeout: 10)
        @shutdown_called = true
        errors = []
        @sources.each_key do |name|
          begin
            stop_source!(name, timeout: timeout)
          rescue => e
            errors << e
          end
        end
        raise Sequel::Error, "errors during CutoverSubscription shutdown: #{errors.map(&:message).join('; ')}" unless errors.empty?
        true
      end

      # Event queue used when no :handler was supplied.
      def pop_event(timeout: nil)
        if timeout
          deadline = @clock.call + timeout
          while (remaining = deadline - @clock.call) > 0
            event = @queue.pop(true) rescue nil
            return event if event
            sleep([remaining, 0.01].min)
          end
          nil
        else
          @queue.pop
        end
      end

      private

      def source_state(source)
        name = source.to_sym
        state = @sources[name]
        raise Sequel::Error, "unknown cutover source #{source.inspect}; known: #{@sources.keys.inspect}" if state.nil?
        state
      end

      def resolve_database(spec, name)
        if spec.is_a?(Sequel::Database)
          [spec, false]
        elsif spec.is_a?(String)
          options = default_connect_options(name)
          options = options.merge(@connect_options) if @connect_options && !@connect_options.empty?
          [Sequel.connect(spec, options), true]
        elsif spec.is_a?(Hash)
          options = spec.dup
          options[:adapter] ||= :postgres
          driver_options = (options[:driver_options] || {}).dup
          driver_options[:application_name] ||= default_application_name(name)
          options[:driver_options] = driver_options
          options[:max_connections] ||= 8
          options = options.merge(@connect_options) if @connect_options && !@connect_options.empty?
          [Sequel.connect(options), true]
        else
          raise Sequel::Error, "cutover source #{name} spec must be a Sequel::Database, connection string or Hash, got #{spec.class}"
        end
      end

      def default_connect_options(name)
        {
          :adapter => :postgres,
          :max_connections => 8,
          :driver_options => { :application_name => default_application_name(name) }
        }.merge(@connect_options || OPTS)
      end

      def default_application_name(name)
        "sequel-cutover-#{name}-#{Process.pid}".slice(0, 63)
      end

      def ensure_schema(state)
        state.db.extension(:pg_cutover_subscription) unless state.db.respond_to?(:create_cutover_tables)
        state.db.create_cutover_tables(
          :log_table => @log_table,
          :receipt_table => @receipt_table
        )
      end

      def run_source(state)
        while !state.stopping
          begin
            state.db.listen(
              @channel,
              :timeout => @listener_timeout,
              :after_listen => lambda { |conn| on_listen_ready(state, conn) },
              # A callable :loop is invoked after every wait_for_notify
              # iteration (notification or timeout); it drives reconciliation
              # and throws :stop for cooperative shutdown.
              :loop => lambda { |_conn| tick(state) }
            ) do |_channel, _pid, payload|
              on_notification(state, payload)
            end
          rescue => e
            break if state.stopping
            state.error = e
            state.stats[:listener_errors] += 1
            log_warn("cutover listener for #{state.name} failed: #{e.class}: #{e.message}")
            sleep(0.2)
          end
        end
      end

      def on_listen_ready(state, conn)
        state.listener_pid = conn.backend_pid rescue nil
        state.ready_pid = state.listener_pid || true
        state.broadcast
      end

      # Invoked after every wait_for_notify iteration (notification or
      # timeout).  Honors cooperative shutdown via the documented :stop
      # throw FIRST (the flag may be set while wait_for_notify is blocked),
      # then throttles the incremental reconciliation safety net.
      def tick(state)
        throw :stop if state.stopping
        now = @clock.call
        if state.last_reconcile_at.nil? || (now - state.last_reconcile_at) >= @reconcile_interval
          state.last_reconcile_at = now
          begin
            reconcile_incremental(state)
          rescue => e
            state.stats[:reconcile_errors] += 1
            state.error = e
            log_warn("reconcile for #{state.name} failed: #{e.class}: #{e.message}")
          end
        end
      end

      def reconcile_incremental(state)
        if state.scan_seq.nil?
          state.scan_seq = state.db[@log_table].max(:seq) || 0
          return
        end
        rows = state.db[@log_table].where(Sequel[:seq] > state.scan_seq).order(:seq).all
        rows.each { |row| emit(state, row, :reconcile) }
        state.scan_seq = rows.map { |row| row[:seq].to_i }.max || state.scan_seq
      end

      def on_notification(state, payload)
        state.stats[:notifications] += 1
        begin
          data = CutoverProtocol.decode(payload)
        rescue ArgumentError => e
          state.stats[:malformed_payloads] += 1
          log_warn("cutover source #{state.name}: #{e.message}")
          return
        end
        seq = data['q'].to_i
        row = fetch_row(state, seq)
        if row.nil?
          # The notification is only emitted after commit, so the row should
          # always be visible.  Record the anomaly and let reconciliation
          # pick the row up; do not fabricate an event without the log row.
          state.stats[:log_row_missing] += 1
          log_warn("cutover source #{state.name}: notification seq=#{seq} has no committed log row")
          return
        end
        emit(state, row, :notify, data)
      end

      def fetch_row(state, seq)
        state.db[@log_table].where(:seq => seq).first
      rescue => e
        state.stats[:row_fetch_errors] += 1
        state.error = e
        nil
      end

      # Serialized delivery core.  +row+ is a symbol-keyed row from the
      # durable log.  +data+ is the decoded NOTIFY payload when available.
      def emit(state, row, origin, data = nil)
        seq = row[:seq].to_i
        key = row[:event_key].to_s
        return nil if seq <= 0 || key.empty?

        event = nil
        state.synchronize do
          if state.delivered_seqs.include?(seq)
            state.stats[:duplicate_deliveries] += 1
            return nil
          end
          state.delivered_seqs.add(seq)
          state.delivered_keys.add(key)

          received_at = @clock.call
          latency_ms = latency_for(data, row, received_at)
          event = CutoverEvent.new(
            :source => state.name,
            :seq => seq,
            :key => key,
            :channel => row[:channel] || @channel,
            :payload => data,
            :row => row,
            :origin => origin,
            :received_at => received_at,
            :latency_ms => latency_ms,
            :listener_pid => state.listener_pid
          )
          state.order << key
          state.events << event
          state.stats[:delivered] += 1
          state.stats[:"origin_#{origin}"] += 1
        end

        dispatch_handler(state, event)
        write_receipt(state, event) if @write_receipts && @receipt_table
        state.broadcast
        event
      end

      def latency_for(data, row, received_at)
        t0 = nil
        if data.is_a?(Hash) && data['t0']
          t0 = data['t0'].to_f
        elsif row[:payload].is_a?(String) && !row[:payload].empty?
          begin
            t0 = CutoverProtocol.decode(row[:payload])['t0']&.to_f
          rescue ArgumentError
            nil
          end
        end
        return nil unless t0 && t0 > 0
        latency = (received_at - t0) * 1000.0
        latency.finite? ? latency.round(3) : nil
      end

      def dispatch_handler(state, event)
        if @handler
          begin
            @handler.call(event)
            state.stats[:handler_calls] += 1
          rescue => e
            state.handler_errors << e
            state.stats[:handler_errors] += 1
            log_warn("cutover handler for source #{state.name} event #{event.key} failed: #{e.class}: #{e.message}")
          end
        else
          @queue.push(event)
        end
      end

      def write_receipt(state, event)
        begin
          state.db[@receipt_table].insert_conflict(
            :target => [:subscriber_id, :source, :event_key],
            :update => {
              :seq => event.seq,
              :status => 'acked',
              :latency_ms => event.latency_ms,
              :acked_at => Sequel::CURRENT_TIMESTAMP
            }
          ).insert(
            :subscriber_id => @subscriber_id,
            :source => state.name.to_s,
            :seq => event.seq,
            :event_key => event.key,
            :status => 'acked',
            :latency_ms => event.latency_ms,
            :received_at => Sequel::CURRENT_TIMESTAMP,
            :acked_at => Sequel::CURRENT_TIMESTAMP
          )
          state.stats[:receipts_written] += 1
        rescue => e
          state.stats[:receipt_errors] += 1
          log_warn("receipt write for #{state.name}/#{event.key} failed: #{e.class}: #{e.message}")
        end
      end

      def log_warn(message)
        return unless @logger
        if @logger.respond_to?(:warn)
          @logger.warn(message)
        elsif @logger.respond_to?(:call)
          @logger.call(:warn, message)
        end
      end
    end

    # Database helper methods added by the :pg_cutover_subscription extension.
    module CutoverSubscriptionDatabaseMethods
      # Create the durable event log and acknowledgement receipt tables if
      # they do not already exist.  Both tables are append/ack oriented and
      # safe to create concurrently from multiple processes; the small
      # rescue below absorbs the PostgreSQL catalog race where two sessions
      # create the same table at once and a loser gets a unique violation
      # on pg_type_typname_nsp_index.
      def create_cutover_tables(opts = OPTS)
        log_table = opts[:log_table] || CutoverProtocol::LOG_TABLE
        receipt_table = opts[:receipt_table] || CutoverProtocol::RECEIPT_TABLE

        create_cutover_table(log_table) do
          primary_key :seq, :type => :Bignum
          String :event_key, :null => false, :unique => true
          String :channel, :null => false
          String :source
          Time :created_at, :null => false, :default => Sequel.lit('clock_timestamp()')
        end

        create_cutover_table(receipt_table) do
          String :subscriber_id, :null => false
          String :source, :null => false
          Bignum :seq, :null => false
          String :event_key, :null => false
          String :status, :null => false, :default => 'acked'
          Float :latency_ms
          Time :received_at, :null => false, :default => Sequel.lit('clock_timestamp()')
          Time :acked_at, :null => false, :default => Sequel.lit('clock_timestamp()')
          primary_key [:subscriber_id, :source, :event_key]
        end
        true
      end

      # create_table? with concurrent-creation race tolerance.
      def create_cutover_table(table, &block)
        create_table?(table, &block)
      rescue Sequel::DatabaseError => e
        raise unless e.message =~ /already exists|duplicate key|pg_type_typname|unique constraint|UniqueViolation/i
        sleep(0.15)
        nil
      end

      # Insert one durable event-log row and return its unique sequence
      # number.  Call this inside the same transaction as
      # #notify_cutover_event so the row and the NOTIFY commit together.
      def insert_cutover_event(event_key, opts = OPTS)
        log_table = opts[:log_table] || CutoverProtocol::LOG_TABLE
        channel = opts[:channel] || CutoverProtocol::DEFAULT_CHANNEL
        values = {
          :event_key => event_key.to_s,
          :channel => channel.to_s
        }
        values[:source] = opts[:source].to_s if opts[:source]
        self[log_table].insert(values)
      end

      # Send the cutover NOTIFY for an event previously inserted with
      # #insert_cutover_event.  Must be called inside the emitting
      # transaction; PostgreSQL delivers it only at commit.
      def notify_cutover_event(seq, event_key, opts = OPTS)
        channel = opts[:channel] || CutoverProtocol::DEFAULT_CHANNEL
        payload = CutoverProtocol.encode(
          :source => opts[:source] || :primary,
          :seq => seq,
          :key => event_key,
          :channel => channel,
          :t0 => opts[:t0],
          :extra => opts[:extra]
        )
        notify(channel, :payload => payload)
        payload
      end

      # Atomically insert the event row and emit its NOTIFY in one
      # transaction.  Returns a Hash with :seq, :key and :payload.  This is
      # the recommended publishing pattern for ordinary (non-held) writes.
      def publish_notification_event(event_key, opts = OPTS)
        channel = opts[:channel] || CutoverProtocol::DEFAULT_CHANNEL
        payload_text = nil
        seq = transaction do
          inserted_seq = insert_cutover_event(event_key, opts.merge(:channel => channel))
          payload_text = notify_cutover_event(inserted_seq, event_key, opts.merge(:channel => channel))
          inserted_seq
        end
        { :seq => seq, :key => event_key.to_s, :channel => channel, :payload => payload_text }
      end

      # Build a CutoverSubscription backed by this Database plus any other
      # sources.  +sources+ maps additional source names to specs; this
      # database is registered under +:self+ (or opts[:self_name]).
      def cutover_subscription(sources = {}, opts = OPTS)
        self_name = opts[:self_name] || :self
        all_sources = { self_name => self }.merge(sources)
        CutoverSubscription.new(opts.merge(:sources => all_sources))
      end
    end
  end

  Database.register_extension(:pg_cutover_subscription, Postgres::CutoverSubscriptionDatabaseMethods)
end
