# frozen_string_literal: true

require "json"
require "time"

module ReloadDrill
  # Append-only structured event log.
  #
  # Every drill step emits one event both as a JSON line (drill.jsonl, for
  # machine verification) and as a human-readable timeline line (drill.log).
  # A global monotonically increasing sequence number makes the ordering of
  # borrow / return / close / config-adoption events unambiguous.
  class EventLog
    attr_reader :run_id, :seq, :events, :jsonl_path, :log_path, :result_path

    def initialize(log_dir:, run_id: nil, echo: true)
      require "fileutils"
      FileUtils.mkdir_p(log_dir)
      @log_dir = log_dir
      @echo = echo
      @jsonl_path = File.join(log_dir, "drill.jsonl")
      @log_path = File.join(log_dir, "drill.log")
      @result_path = File.join(log_dir, "drill-result.json")
      @run_id = run_id || Time.now.strftime("%Y%m%d-%H%M%S")
      @seq = 0
      @events = []
      @mutex = Mutex.new
      @jsonl = File.open(@jsonl_path, "w")
      @human = File.open(@log_path, "w")
      @jsonl.sync = true
      @human.sync = true
    end

    def event(name, scenario: "-", thread: Thread.current.name || "main", **fields)
      @mutex.synchronize do
        @seq += 1
        ev = {
          seq: @seq,
          ts: Time.now.iso8601(3),
          monotonic_ms: (Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000).round,
          run_id: @run_id,
          scenario: scenario,
          thread: thread,
          event: name
        }.merge(fields)
        @events << ev
        @jsonl.puts(JSON.generate(ev))
        @human.puts(format_human(ev))
        $stdout.puts(format_human(ev)) if @echo
        ev
      end
    end

    def events_named(name, scenario: nil)
      @events.select { |ev| ev[:event] == name && (scenario.nil? || ev[:scenario] == scenario) }
    end

    def first_seq(name, scenario:)
      ev = @events.find { |e| e[:event] == name && e[:scenario] == scenario }
      ev&.dig(:seq)
    end

    def write_result(report)
      File.write(@result_path, JSON.pretty_generate(report))
    end

    def close
      @jsonl.close unless @jsonl.closed?
      @human.close unless @human.closed?
    end

    private

    HUMAN_SKIP_KEYS = %i[seq ts monotonic_ms run_id scenario thread event].freeze

    def format_human(ev)
      kv = ev.reject { |key, _| HUMAN_SKIP_KEYS.include?(key) }
             .map { |key, value| "#{key}=#{format_value(value)}" }
             .join(" ")
      timestamp = ev[:ts][11..22]
      "[#{format("%03d", ev[:seq])}] #{timestamp} #{ev[:scenario].ljust(26)} #{ev[:thread].ljust(24)} #{ev[:event]}#{kv.empty? ? "" : " #{kv}"}"
    end

    def format_value(value)
      case value
      when Array
        "[" + value.map { |v| format_value(v) }.join(",") + "]"
      when Hash
        "{" + value.map { |k, v| "#{k}:#{format_value(v)}" }.join(",") + "}"
      when nil
        "-"
      else
        value.to_s
      end
    end
  end
end
