# frozen_string_literal: true

require 'optparse'
require 'json'
require 'fileutils'
require_relative 'controller'
require_relative 'store'

module DriverSwitch
  # Command-line surface for the local drill. Parses one verb at a time so an
  # on-call operator can run the exact switch steps manually and inspect the
  # ledger between every move. No Thor/runtime gem dependency: stdlib only.
  #
  # Each invocation resumes from state.json and appends to ledger.jsonl, so
  # the whole drill survives across separate shell commands, like a real
  # change ticket being worked over time.
  class CLI
    LEDGER_DEFAULT = 'drill-run/ledger.jsonl'

    VERBS = %w[
      init
      native-observe
      switch
      sweep
      clear-fault
      backfill
      status
      readiness
      trajectory
      verify
      restore
      run-drill
    ].freeze

    MUTATING_VERBS = %w[
      init native-observe switch sweep clear-fault backfill restore run-drill
    ].freeze

    def initialize(argv)
      @verb = argv.first
      @args = argv[1..] || []
      @ledger_path = ENV['DRIVER_SWITCH_LEDGER'] || LEDGER_DEFAULT
      @json = false
      @tick = nil
      parse_options
    end

    def call
      raise OptionParser::MissingArgument, "unknown verb: #{@verb.inspect}" unless VERBS.include?(@verb)

      send(:"verb_#{@verb.gsub('-', '_')}")
      persist if MUTATING_VERBS.include?(@verb)
    rescue Controller::IllegalTransition, Controller::NotReady => error
      warn "BLOCKED: #{error.message}"
      exit 2
    rescue ScanFault => error
      warn "SCAN FAULT: #{error.message}"
      exit 3
    end

    private

    def parse_options
      parser = OptionParser.new do |opts|
        opts.on('--ledger PATH') { |path| @ledger_path = path }
        opts.on('--json') { @json = true }
        opts.on('--tick T', Integer, 'advance virtual clock to time T before the action') { |tick| @tick = tick }
      end
      parser.parse!(@args)
    end

    def run_dir
      File.dirname(@ledger_path)
    end

    def store
      @store ||= Store.new(run_dir)
    end

    def controller
      @controller ||= Controller.new(ledger_path: @ledger_path).restore_snapshot(store.load)
    end

    def persist
      store.save(controller.snapshot)
    end

    def advance_clock
      controller.clock.advance(@tick - controller.clock.now) if @tick && @tick >= controller.clock.now
    end

    def emit(object)
      if @json
        puts JSON.pretty_generate(JSON.parse(JSON.generate(object)))
      else
        puts render(object)
      end
    end

    def verb_init
      FileUtils.mkdir_p(run_dir)
      File.truncate(@ledger_path, 0) if File.exist?(@ledger_path)
      store.reset
      @controller = Controller.new(ledger_path: @ledger_path)
      controller.ledger.append(at: 0, kind: 'drill_initialized',
                               directories: Scenario::DIRECTORIES,
                               switch_at: Scenario.switch_at,
                               fault: Scenario.fault)
      emit(ok: true, ledger: @ledger_path, state: store.path,
           next_step: 'native-observe DIR --tick 4')
    end

    def verb_native_observe
      advance_clock
      batch = controller.native_observe(required_dir)
      emit(batch: batch.to_h, hint: 'repeat per dir, then run: switch --tick 5')
    end

    def verb_switch
      advance_clock
      controller.switch_to_polling(at: controller.clock.now)
      emit(controller.status)
    end

    def verb_sweep
      advance_clock
      batch = controller.polling_sweep(required_dir)
      emit(batch: batch.to_h, status: controller.status)
    end

    def verb_clear_fault
      advance_clock
      controller.clear_fault(required_dir)
      emit(controller.status)
    end

    def verb_backfill
      advance_clock
      batch = controller.backfill(required_dir)
      emit(batch: batch.to_h, status: controller.status)
    end

    def verb_status
      emit(controller.status)
    end

    def verb_readiness
      emit(ready: controller.ready?, gates: controller.readiness)
    end

    def verb_restore
      controller.restore_native
      emit(controller.status)
    end

    def verb_verify
      emit(controller.ledger.verify.merge(path: @ledger_path))
    end

    def verb_trajectory
      rows = controller.ledger.entries.map do |entry|
        { seq: entry[:seq], at: entry[:at], kind: entry[:kind], data: entry[:data] }
      end
      emit(rows)
    end

    # End-to-end, non-interactive version of the manual runbook. Advances the
    # virtual clock between every action and exercises the fault branch.
    def verb_run_drill
      FileUtils.mkdir_p(run_dir)
      File.truncate(@ledger_path, 0) if File.exist?(@ledger_path)
      store.reset
      @controller = Controller.new(ledger_path: @ledger_path)
      c = controller
      c.ledger.append(at: 0, kind: 'drill_initialized',
                      directories: Scenario::DIRECTORIES,
                      switch_at: Scenario.switch_at, fault: Scenario.fault)

      Scenario::DIRECTORIES.each { |dir| c.native_observe(dir) }
      c.clock.advance(Scenario.switch_at - c.clock.now)
      c.switch_to_polling(at: c.clock.now)

      [6, 8].each do |tick|
        c.clock.advance(tick - c.clock.now)
        Scenario::DIRECTORIES.each { |dir| c.polling_sweep(dir) }
      end

      c.clock.advance(10 - c.clock.now)
      c.clear_fault('svc-a')
      [11, 12].each do |tick|
        c.clock.advance(tick - c.clock.now)
        Scenario::DIRECTORIES.each { |dir| c.backfill(dir) }
      end

      emit(run: 'complete', verify: c.ledger.verify, status: c.status,
           readiness: { ready: c.ready?, gates: c.readiness })
    end

    def required_dir
      dir = @args.shift
      raise OptionParser::MissingArgument, 'usage requires a DIR argument (svc-a or svc-b)' unless dir
      raise OptionParser::MissingArgument, "unknown dir #{dir}" unless Scenario::DIRECTORIES.include?(dir)

      dir
    end

    def render(object, indent = 0)
      pad = '  ' * indent
      case object
      when Hash
        object.map { |key, value| "#{pad}#{key}:\n#{render(value, indent + 1)}" }.join("\n")
      when Array
        object.map { |value| render(value, indent) }.join("\n")
      when nil
        "#{pad}~"
      else
        "#{pad}#{object}"
      end
    end
  end
end
