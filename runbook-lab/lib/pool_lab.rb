# frozen_string_literal: true

require "json"
require "thread"
require "fileutils"

LAB_LIB_DIR = __dir__
WORKSPACE_LIB = File.expand_path("../../lib", LAB_LIB_DIR)
$LOAD_PATH.unshift(WORKSPACE_LIB) unless $LOAD_PATH.include?(WORKSPACE_LIB)
require "connection_pool"

# In-memory verification lab for the two-pool circular-wait runbook.
#
# It drives the REAL ConnectionPool implementation shipped in the workspace
# (lib/connection_pool.rb) against in-memory connection doubles, and records
# every borrow / release / timeout / cancel event into an append-only ledger.
module PoolLab
  MONOTONIC = Process::CLOCK_MONOTONIC

  def self.now
    Process.clock_gettime(MONOTONIC)
  end

  def self.deep_symbolize_keys(obj)
    case obj
    when Hash
      obj.each_with_object({}) { |(k, v), h| h[k.to_sym] = deep_symbolize_keys(v) }
    when Array
      obj.map { |v| deep_symbolize_keys(v) }
    else
      obj
    end
  end

  class LabError < StandardError; end

  # Raised at the LabPool boundary so the producing pool is never confused
  # with the pool the caller happens to be nested inside. The underlying
  # ConnectionPool::TimeoutError is recorded verbatim in the ledger.
  class PoolBorrowTimeout < LabError
    attr_reader :producing_pool, :timeout_s, :raw_message

    def initialize(producing_pool:, timeout_s:, raw_message:)
      @producing_pool = producing_pool
      @timeout_s = timeout_s
      @raw_message = raw_message
      super("borrow timeout on pool=#{producing_pool} after #{timeout_s}s (#{raw_message})")
    end
  end

  # Cooperative / operator cancellation raised into a drill task.
  class JobCancelled < LabError; end

  # In-memory double for a report source connection or a write-target connection.
  # Identity (id) is stable for the lifetime of the pool object so trace analysis
  # can follow the same borrowed object across acquire / release / reuse.
  class MemoryConnection
    attr_reader :id, :role, :born_at
    attr_accessor :closed

    def initialize(role:, id:)
      @role = role
      @id = id
      @born_at = PoolLab.now
      @closed = false
      @calls = []
      @mutex = Mutex.new
    end

    def query(slice)
      @mutex.synchronize { @calls << [:query, slice] }
      "source-rows(#{slice})"
    end

    def prepare_write(batch)
      @mutex.synchronize { @calls << [:prepare_write, batch] }
      "write-prepared(#{batch})"
    end

    def write_row(row)
      @mutex.synchronize { @calls << [:write_row, row] }
      "written(#{row})"
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end

    def call_count
      @mutex.synchronize { @calls.size }
    end
  end

  # Deterministic timing primitive: a Gate is opened once by the choreographer
  # and blocks waiting tasks until the controlled interleaving point.
  class Gate
    def initialize
      @mutex = Mutex.new
      @cond = ConditionVariable.new
      @open = false
    end

    def open!
      @mutex.synchronize { @open = true; @cond.broadcast }
    end

    def open?
      @mutex.synchronize { @open }
    end

    def wait(timeout: nil)
      @mutex.synchronize do
        return true if @open
        if timeout.nil?
          @cond.wait(@mutex) until @open
          true
        else
          deadline = PoolLab.now + timeout
          until @open
            remaining = deadline - PoolLab.now
            return false if remaining <= 0
            @cond.wait(@mutex, remaining)
          end
          true
        end
      end
    end
  end

  # Append-only event ledger. Every event carries a monotonic relative time,
  # a global sequence number and the drill id; the same stream is written as
  # JSONL so a decision can be reproduced from the file alone.
  class Ledger
    attr_reader :drill, :events, :path, :t0

    def initialize(drill:, output_root:)
      @drill = drill
      @t0 = PoolLab.now
      @events = []
      @lock = Mutex.new
      @subscribers = []
      trace_dir = File.join(output_root, "traces")
      FileUtils.mkdir_p(trace_dir)
      @path = File.join(trace_dir, "#{drill}.jsonl")
      @file = File.open(@path, "w")
      @file.sync = true
      @seq = 0
    end

    def on_event(&block)
      @lock.synchronize { @subscribers << block }
    end

    def record(type, **fields)
      event = nil
      subscribers = nil
      @lock.synchronize do
        @seq += 1
        event = { seq: @seq, t: (PoolLab.now - @t0).round(6), drill: @drill, event: type }
        fields.each { |key, value| event[key] = value }
        @events << event
        @file.write(JSON.generate(event) + "\n")
        subscribers = @subscribers.dup
      end
      subscribers.each { |block| block.call(event) rescue nil }
      event
    end

    def close
      @file.close unless @file.closed?
    end

    def self.load_jsonl(path)
      events = File.readlines(path, chomp: true).reject { |line| line.empty? }
                  .map do |line|
                    event = PoolLab.deep_symbolize_keys(JSON.parse(line))
                    event[:event] = event[:event].to_sym if event[:event]
                    event[:outcome] = event[:outcome].to_sym if event[:outcome]
                    event
                  end
      ledger = allocate
      ledger.instance_variable_set(:@drill, events.first&.dig(:drill) || "replay")
      ledger.instance_variable_set(:@events, events)
      ledger.instance_variable_set(:@path, File.expand_path(path))
      ledger.instance_variable_set(:@t0, 0.0)
      ledger.instance_variable_set(:@lock, Mutex.new)
      ledger.instance_variable_set(:@subscribers, [])
      ledger.instance_variable_set(:@file, nil)
      ledger.instance_variable_set(:@seq, events.size)
      ledger
    end
  end

  # Tracing facade over one real ConnectionPool plus its in-memory factory.
  # Two borrow styles are exposed on purpose:
  #   * borrow()         -> real ConnectionPool#with nesting (ensure checkin)
  #   * checkout_manual()/checkin_manual() -> raw borrow without cleanup (unsafe)
  class LabPool
    attr_reader :name, :role, :size, :default_timeout, :ledger, :objects, :pool

    def initialize(name:, role:, size: 1, timeout: 0.3, ledger:)
      @name = name
      @role = role
      @size = size
      @default_timeout = timeout
      @ledger = ledger
      @objects = {}
      @factory_lock = Mutex.new
      @counter = 0
      @pool = ConnectionPool.new(size: size, timeout: timeout, name: name) do
        @factory_lock.synchronize { @counter += 1 }
        object_id = "#{role.upcase}-%02d" % @counter
        connection = MemoryConnection.new(role: role, id: object_id)
        @objects[object_id] = connection
        connection
      end
    end

    def cap_snapshot
      stack = @pool.instance_variable_get(:@available)
      { pool: @name, size: @size, available: @pool.available, idle: @pool.idle,
        created: stack.instance_variable_get(:@created) }
    end

    # Safe nested borrow. The gem's own `with` provides the interrupt-safe
    # ensure { checkin } contract exercised by the drills.
    def borrow(task:, timeout: nil, &block)
      timeout ||= @default_timeout
      @ledger.record(:checkout_attempt, task: task, pool: @name, timeout_s: timeout, style: :with)
      object_id = nil
      begin
        @pool.with(timeout: timeout) do |connection|
          object_id = connection.id
          @ledger.record(:lease_acquired, task: task, pool: @name, object_id: object_id,
                         cap: cap_snapshot, style: :with)
          block.call(connection)
        end
        @ledger.record(:lease_released, task: task, pool: @name, object_id: object_id,
                       reason: "normal_block_exit", cap: cap_snapshot, style: :with)
      rescue ConnectionPool::TimeoutError => error
        @ledger.record(:checkout_timeout, task: task, pool: @name,
                       raised_by_pool: @name, error_class: error.class.name,
                       message: error.message, timeout_s: timeout, cap: cap_snapshot)
        raise PoolBorrowTimeout.new(producing_pool: @name, timeout_s: timeout,
                                    raw_message: error.message)
      rescue => error
        if object_id
          @ledger.record(:lease_released, task: task, pool: @name, object_id: object_id,
                         reason: "exception:#{error.class.name}", error_message: error.message,
                         cap: cap_snapshot, style: :with)
        end
        raise
      end
      nil
    end

    # Raw checkout for the unsafe integration pattern (caller owns return).
    def checkout_manual(task:, timeout: nil)
      timeout ||= @default_timeout
      @ledger.record(:checkout_attempt, task: task, pool: @name, timeout_s: timeout, style: :manual)
      begin
        connection = @pool.checkout(timeout: timeout)
      rescue ConnectionPool::TimeoutError => error
        @ledger.record(:checkout_timeout, task: task, pool: @name,
                       raised_by_pool: @name, error_class: error.class.name,
                       message: error.message, timeout_s: timeout, cap: cap_snapshot, style: :manual)
        raise PoolBorrowTimeout.new(producing_pool: @name, timeout_s: timeout,
                                   raw_message: error.message)
      end
      @ledger.record(:lease_acquired, task: task, pool: @name, object_id: connection.id,
                     cap: cap_snapshot, style: :manual)
      connection
    end

    def checkin_manual(task:, connection:, reason: "normal_block_exit")
      @pool.checkin
      @ledger.record(:lease_released, task: task, pool: @name, object_id: connection.id,
                     reason: reason, cap: cap_snapshot, style: :manual)
      nil
    end

    # Lab-only operator recovery: force a terminally-orphaned object back onto
    # the TimedStack. The real gem has no cross-thread checkin API, so in
    # production this maps to worker/job restart or pool reload/recreate.
    def admin_reclaim(object_id, reason: "orphan-lease-force-return")
      connection = @objects[object_id]
      raise "unknown object id #{object_id}" unless connection
      stack = @pool.instance_variable_get(:@available)
      stack.push(connection)
      @ledger.record(:recovery_reclaim, pool: @name, object_id: object_id,
                     reason: reason, cap: cap_snapshot)
      connection
    end

    def probe_borrow(task: "capacity-probe", timeout: 1.0)
      seen = nil
      borrow(task: task, timeout: timeout) { |connection| seen = connection.id }
      seen
    end
  end

  # Reconstructs the resource allocation / wait-for graph from the ledger and
  # emits an evidence-backed recovery decision. It never looks at the last
  # pool name in a log line: every edge is tied to a checkout attempt, a
  # concrete object identity, an acquisition timestamp and a capacity snapshot.
  class RecoveryAnalyzer
    CYCLE_VICTIM_RULE = "cycle:abort-youngest-holder (latest first-acquire time)"
    ORPHAN_RULE = "orphan:task-terminated-without-lease-release"

    def self.analyze(events, snapshot_seq: nil)
      prefix = snapshot_seq ? events.select { |event| event[:seq] <= snapshot_seq } : events.dup
      leases = {}
      attempts = []
      tasks = {}

      prefix.each do |event|
        case event[:event]
        when :thread_start
          tasks[event[:task]] ||= { task: event[:task], state: :running }
        when :task_finished
          tasks[event[:task]] = { task: event[:task], state: :terminated,
                                  outcome: event[:outcome], error_class: event[:error_class] }
        when :checkout_attempt
          attempts << { task: event[:task], pool: event[:pool], seq: event[:seq], t: event[:t],
                        timeout_s: event[:timeout_s], style: event[:style], terminal: nil,
                        object_id: nil }
        when :lease_acquired
          attempt = attempts.reverse.find { |a| a[:task] == event[:task] && a[:pool] == event[:pool] && a[:terminal].nil? }
          if attempt
            attempt[:terminal] = :acquired
            attempt[:object_id] = event[:object_id]
          end
          leases[[event[:pool], event[:object_id]]] = {
            pool: event[:pool], object_id: event[:object_id], task: event[:task],
            acquired_seq: event[:seq], acquired_t: event[:t], released: false,
            release_reason: nil, cap_at_acquire: event[:cap]
          }
        when :checkout_timeout
          attempt = attempts.reverse.find { |a| a[:task] == event[:task] && a[:pool] == event[:pool] && a[:terminal].nil? }
          attempt&.[]=(:terminal, :timeout)
        when :lease_released
          lease = leases[[event[:pool], event[:object_id]]]
          if lease
            lease[:released] = true
            lease[:released_seq] = event[:seq]
            lease[:released_t] = event[:t]
            lease[:release_reason] = event[:reason]
            lease[:cap_at_release] = event[:cap]
          end
        when :recovery_reclaim
          lease = leases[[event[:pool], event[:object_id]]]
          if lease
            lease[:released] = true
            lease[:released_seq] = event[:seq]
            lease[:released_t] = event[:t]
            lease[:release_reason] = :recovery_reclaim
            lease[:cap_at_release] = event[:cap]
          end
        end
      end

      active_leases = leases.values.reject { |lease| lease[:released] }
      active_waits = attempts.select { |attempt| attempt[:terminal].nil? }

      edges = []
      active_waits.each do |wait|
        holders = active_leases.select { |lease| lease[:pool] == wait[:pool] }
        if holders.empty?
          edges << { from: wait[:task], to: "pool:#{wait[:pool]}", wait_seq: wait[:seq],
                     wait_t: wait[:t], waited_pool: wait[:pool], holder_task: nil,
                     object_id: nil, acquired_t: nil }
        else
          holders.each do |lease|
            edges << { from: wait[:task], to: lease[:task], wait_seq: wait[:seq], wait_t: wait[:t],
                       waited_pool: wait[:pool], holder_task: lease[:task],
                       holder_pool: lease[:pool], object_id: lease[:object_id],
                       acquired_seq: lease[:acquired_seq], acquired_t: lease[:acquired_t] }
          end
        end
      end

      cycles = find_cycles(edges)
      { leases: leases.values, active_leases: active_leases, attempts: attempts,
        active_waits: active_waits, tasks: tasks, edges: edges, cycles: cycles }
    end

    def self.decide(events, snapshot_seq: nil)
      state = analyze(events, snapshot_seq: snapshot_seq)

      if (cycle = state[:cycles].first)
        victim = choose_victim(cycle, state[:active_leases])
        victim_leases = state[:active_leases].select { |lease| lease[:task] == victim }
        cycle_edges = state[:edges].select do |edge|
          edge[:holder_task] && cycle.include?(edge[:from]) && cycle.include?(edge[:to])
        end
        return {
          decision: "cancel_victim", rule: CYCLE_VICTIM_RULE, snapshot_seq: snapshot_seq,
          cycle: cycle, victim_task: victim,
          evidence_edges: cycle_edges.map { |edge| edge.slice(:from, :to, :waited_pool, :wait_t,
                                                              :holder_task, :object_id, :acquired_t) },
          target_leases: victim_leases.map { |lease| { pool: lease[:pool], object_id: lease[:object_id],
                                                      acquired_t: lease[:acquired_t], acquired_seq: lease[:acquired_seq] } },
          capacity_now: capacity_summary(state)
        }
      end

      orphans = state[:active_leases].select do |lease|
        task = state[:tasks][lease[:task]]
        task && task[:state] == :terminated && task[:outcome] != :ok
      end
      if orphans.any?
        return {
          decision: "force_release_orphan", rule: ORPHAN_RULE, snapshot_seq: snapshot_seq,
          orphans: orphans.map do |lease|
            task = state[:tasks][lease[:task]]
            { pool: lease[:pool], object_id: lease[:object_id], holder_task: lease[:task],
              acquired_t: lease[:acquired_t], acquired_seq: lease[:acquired_seq],
              task_outcome: task&.dig(:outcome), task_error_class: task&.dig(:error_class) }
          end,
          capacity_now: capacity_summary(state)
        }
      end

      { decision: "none", rule: "no-cycle-no-orphan", snapshot_seq: snapshot_seq,
        active_leases: state[:active_leases].map { |lease| { pool: lease[:pool], object_id: lease[:object_id], task: lease[:task] } },
        active_waits: state[:active_waits].map { |wait| { task: wait[:task], pool: wait[:pool], t: wait[:t] } },
        capacity_now: capacity_summary(state) }
    end

    def self.capacity_summary(state)
      latest_cap = {}
      state[:leases].each do |lease|
        cap = lease[:cap_at_release] || lease[:cap_at_acquire]
        next unless cap
        latest_cap[lease[:pool]] ||= cap
      end
      state[:active_leases].each do |lease|
        latest_cap[lease[:pool]] = lease[:cap_at_acquire] if lease[:cap_at_acquire]
      end
      latest_cap.transform_values { |cap| cap.slice(:pool, :size, :available, :idle, :created) }
    end

    # Youngest cycle holder = maximum of each task's earliest active acquisition.
    def self.choose_victim(cycle, active_leases)
      candidates = cycle.reject { |node| node.to_s.start_with?("pool:") }
      candidates.max_by do |task|
        first_acquired = active_leases.select { |lease| lease[:task] == task }
                                      .map { |lease| lease[:acquired_t] }.min
        [first_acquired || -1.0, task.to_s]
      end
    end

    # Enumerate simple directed cycles in the task wait-for graph (tiny graphs).
    def self.find_cycles(edges)
      graph = Hash.new { |hash, key| hash[key] = [] }
      edges.each { |edge| graph[edge[:from]] << edge[:to] unless edge[:from] == edge[:to] }
      cycles = []
      graph.keys.uniq.sort.each do |start|
        path = [start]
        on_path = { start => true }
        dfs = nil
        dfs = lambda do |node|
          graph[node].each do |next_node|
            if next_node == start && path.size >= 2
              cycles << (path + [start]).dup
            elsif !on_path[next_node]
              path << next_node
              on_path[next_node] = true
              dfs.call(next_node)
              on_path.delete(next_node)
              path.pop
            end
          end
        end
        dfs.call(start)
      end
      cycles.uniq
    end

    # Total time intervals during which a pool's single object was checked out,
    # paired from lease_acquired / lease_released event streams.
    def self.busy_intervals(events, pool)
      open = []
      intervals = []
      events.each do |event|
        next unless event[:pool] == pool
        case event[:event]
        when :lease_acquired
          open << { task: event[:task], object_id: event[:object_id], start: event[:t] }
        when :lease_released, :recovery_reclaim
          entry = open.pop
          if entry
            intervals << { task: entry[:task], object_id: entry[:object_id],
                           start_t: entry[:start], end_t: event[:t],
                           duration: (event[:t] - entry[:start]).round(6),
                           end_reason: event[:reason] }
          end
        end
      end
      intervals
    end

    def self.overlap_seconds(intervals_a, intervals_b)
      total = 0.0
      intervals_a.each do |a|
        intervals_b.each do |b|
          lo = [a[:start_t], b[:start_t]].max
          hi = [a[:end_t], b[:end_t]].min
          total += (hi - lo) if hi > lo
        end
      end
      total.round(6)
    end
  end
end
