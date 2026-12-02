# frozen_string_literal: true

require "json"
require "thread"

module Diag
  # Central, in-process observation ledger for one scenario run.
  #
  # Everything here is *observation only*: the tracer wraps Rails' middleware
  # registration methods and the real RequestStore::Middleware call/initialize
  # path to record provenance and runtime events. It never inserts, removes or
  # reorders a stack entry and never changes a return value. Each scenario runs
  # in its own subprocess (see run_scenario.rb), so ledgers never mix schemes.
  class Trace
    attr_reader :registrations, :events, :rs_calls, :lifecycle
    attr_accessor :request_label, :registration_context

    def initialize
      @mutex = Mutex.new
      @registrations = []   # every config.middleware.* proxy call, in record order
      @events = []          # host custom middleware / controller / error-page reads
      @rs_calls = []        # one record per RequestStore::Middleware#call invocation
      @lifecycle = []       # RequestStore begin!/end!/clear! trace points
      @entry_seq = 0        # creation order of real MiddlewareStack::Middleware entries
      @entry_ids = {}       # entry object_id -> diag entry id
      @instance_entry = {}  # middleware instance object_id -> diag entry id
      @rs_call_seq = 0
      @request_rs_order = Hash.new(0)
      @request_label = nil
      @registration_context = nil
    end

    def synchronize(&block)
      @mutex.synchronize(&block)
    end

    # ---- registration provenance -------------------------------------------

    def record_proxy_call(method:, args:, caller_locations:)
      rec = {
        reg_id: "REG-%03d" % (@registrations.size + 1),
        seq: @registrations.size + 1,
        method: method.to_s,
        target: klass_name(args.first),
        klass: klass_name(args[1].is_a?(Array) ? args[1] : args[1]),
        args: args.map { |a| klass_name(a) || a.to_s },
        source: nil,
        stage: nil,
        generation: nil,
        caller: Provenance.classify(caller_locations),
        recorded_at: Time.now.utc.iso8601
      }
      # For insert_after/insert_before the signature is (target, klass, *args);
      # for use/unshift it is (klass, *args). Normalize the "registered class".
      rec[:registered_klass] =
        if %w[use unshift].include?(rec[:method])
          klass_name(args.first)
        else
          klass_name(args[1])
        end
      prov = Provenance.classify(caller_locations)
      rec[:source] = prov[:source]
      rec[:stage] = @registration_context&.dig(:stage) || prov[:stage]
      rec[:generation] = @registration_context&.dig(:generation)
      @registrations << rec
      rec
    end

    def record_entry_created(entry)
      id = "ENTRY-%03d" % (@entry_seq += 1)
      @entry_ids[entry.object_id] = id
      id
    end

    def entry_id_for(entry)
      @entry_ids[entry.object_id]
    end

    def link_instance(instance, entry)
      @instance_entry[instance.object_id] = @entry_ids[entry.object_id]
    end

    def entry_id_for_instance(instance_object_id)
      @instance_entry[instance_object_id]
    end

    # Join proxy registration records to the final built stack entries.
    #
    # Replay order of proxy operations equals creation order of the real stack
    # entries (MiddlewareStack#use/insert build one Middleware per operation).
    # For RequestStore entries the relative order of RS proxy records matches
    # the relative creation order of RS stack entries, which is what lets the
    # diagnostic explain two rows that print the same class name.
    def assign_sources!(stack)
      entries = stack.middlewares.each_with_index.map do |entry, index|
        {
          position: index + 1, # 1-based outer -> inner (this array order is runtime entry order)
          entry_object_id: entry.object_id,
          entry_id: @entry_ids[entry.object_id],
          created_seq: @entry_ids[entry.object_id] && @entry_ids[entry.object_id].sub("ENTRY-", "").to_i,
          name: entry.klass.is_a?(Module) ? entry.klass.name : entry.klass.to_s,
          args: entry.args.map { |a| klass_name(a) || a.to_s },
          block: !entry.block.nil?
        }
      end

      rs_regs = @registrations.select { |r| r[:registered_klass] == "RequestStore::Middleware" }
      rs_entries = entries.select { |e| e[:name] == "RequestStore::Middleware" }
      if rs_regs.size != rs_entries.size
        raise "Source join mismatch: #{rs_regs.size} RequestStore registration(s) but " \
              "#{rs_entries.size} stack entr(ies)"
      end

      rs_entries.sort_by { |e| e[:created_seq] }.each_with_index do |entry, i|
        reg = rs_regs[i]
        entry[:source] = {
          reg_id: reg[:reg_id],
          source: reg[:source],
          stage: reg[:stage],
          generation: reg[:generation],
          method: reg[:method],
          target: reg[:target],
          caller_file: reg[:caller][:file],
          caller_line: reg[:caller][:line],
          caller_label: reg[:caller][:label]
        }
        entry[:registration] = reg
      end

      entries
    end

    # After requests have produced RS call records, join each runtime instance
    # to its final stack position and registration source.
    def attach_runtime_sources!(entries)
      @rs_calls.each do |call|
        entry_id = @instance_entry[call[:instance_id]]
        entry = entries.find { |e| e[:entry_id] == entry_id }
        call[:entry_id] = entry_id
        call[:position] = entry&.dig(:position)
        call[:source] = entry&.dig(:source)
      end
      @rs_calls
    end

    # ---- runtime events ------------------------------------------------------

    def event(layer:, point:, **data)
      rec = {
        seq: @events.size + 1,
        request: @request_label,
        layer: layer,
        point: point,
        at: Time.now.utc.iso8601(3)
      }.merge(data)
      @events << rec
      rec
    end

    def rs_call_start(middleware, env)
      label = @request_label
      order = (@request_rs_order[label] ||= 0) + 1
      @request_rs_order[label] = order
      rec = {
        call_seq: @rs_call_seq += 1,
        request: label,
        rs_order_within_request: order,
        instance_id: middleware.object_id,
        path: env["PATH_INFO"],
        method: env["REQUEST_METHOD"],
        entered_at: Time.now.utc.iso8601(3),
        enter_active: RequestStore.active?,
        enter_marker: Thread.current[:request_store]&.[](:diag_marker)
      }
      @rs_calls << rec
      rec
    end

    def rs_call_end(middleware, _env, rec, result)
      rec[:outcome] = "returned"
      rec[:status] = result[0] if result.is_a?(Array)
      rec[:exit_active_before_body_close] = RequestStore.active?
      rec[:exit_marker_before_body_close] = Thread.current[:request_store]&.[](:diag_marker)
      rec[:exited_at] = Time.now.utc.iso8601(3)
    end

    def rs_call_raised(middleware, _env, rec, error)
      # The original RequestStore::Middleware#call ensure has already run its
      # end!/clear! by the time this rescue observes the state.
      rec[:outcome] = "raised"
      rec[:error_class] = error.class.name
      rec[:state_after_original_ensure_active] = RequestStore.active?
      rec[:state_after_original_ensure_marker] = Thread.current[:request_store]&.[](:diag_marker)
      rec[:exited_at] = Time.now.utc.iso8601(3)
    end

    def lifecycle_point(event)
      @lifecycle << {
        seq: @lifecycle.size + 1,
        request: @request_label,
        event: event,
        at: Time.now.utc.iso8601(3),
        thread: Thread.current.object_id,
        marker_after: Thread.current[:request_store]&.[](:diag_marker)
      }
    end

    def snapshot
      {
        registrations: @registrations,
        stack_entries: @stack_entries,
        events: @events,
        rs_calls: @rs_calls,
        lifecycle: @lifecycle
      }
    end

    attr_writer :stack_entries

    private

    def klass_name(value)
      return nil if value.nil?
      value.is_a?(Module) ? value.name : value.to_s
    end
  end

  # Classifies a registration call site by the stage that emitted it.
  module Provenance
    module_function

    def classify(caller_locations)
      locations = Array(caller_locations).map do |loc|
        { file: (loc.absolute_path || loc.path).to_s, line: loc.lineno, label: loc.label }
      end

      railtie = locations.find do |l|
        l[:file].end_with?("lib/request_store/railtie.rb") ||
          l[:file].include?("/request_store/railtie.rb") ||
          l[:file] =~ %r{request_store[-\w.]*/lib/request_store/railtie\.rb}
      end
      if railtie
        return { source: "railtie", stage: "railtie_initializer", file: railtie[:file], line: railtie[:line], label: railtie[:label] }
      end

      host = locations.find { |l| l[:file].include?("/diagnostic/lib/host/") || l[:file].include?("diagnostic/lib/diag/register") }
      if host
        return { source: "host", stage: "host_config", file: host[:file], line: host[:line], label: host[:label] }
      end

      framework = locations.find { |l| l[:file].include?("railties-") || l[:file].include?("actionpack-") }
      if framework
        return { source: "framework", stage: "framework", file: framework[:file], line: framework[:line], label: framework[:label] }
      end

      first = locations.first || {}
      { source: "unknown", stage: "unknown", file: first[:file], line: first[:line], label: first[:label] }
    end
  end

  # The single global ledger for this process.
  TRACE = Trace.new
end
