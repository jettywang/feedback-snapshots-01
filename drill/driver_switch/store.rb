# frozen_string_literal: true

require 'json'

module DriverSwitch
  # Persists the mutable runtime state of one drill between CLI invocations.
  #
  # The ledger (ledger.jsonl) remains the append-only, hash-chained source of
  # evidence and is never rewritten. This state.json is a derived checkpoint:
  # current FSM state, virtual clock, per-directory cursors/gaps and coverage
  # markers. It can be deleted and rebuilt from the ledger for forensics, but
  # keeping it makes each CLI verb a short, inspectable step.
  class Store
    SNAPSHOT = 'state.json'

    def initialize(dir)
      @dir = dir
      @path = File.join(dir, SNAPSHOT)
    end

    def exist?
      File.exist?(@path)
    end

    def path
      @path
    end

    def load
      return {} unless exist?

      JSON.parse(File.read(@path), symbolize_names: true)
    end

    def save(snapshot)
      FileUtils.mkdir_p(@dir)
      tmp = "#{@path}.tmp"
      File.write(tmp, JSON.pretty_generate(snapshot))
      File.rename(tmp, @path)
    end

    def reset
      File.delete(@path) if exist?
    end
  end
end
