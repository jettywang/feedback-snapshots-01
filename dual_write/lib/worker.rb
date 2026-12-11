# frozen_string_literal: true

require_relative "dual_write"

module DualWrite
  # Long-running coordinator loop. It is stateless across iterations: every
  # position, truth, decision and outbox row lives in Postgres, so killing and
  # restarting this process (or running a replacement during cutover/rollback)
  # resumes exactly where it left out without duplicating a callback.
  class Worker
    def initialize(sink:, poll_interval: 0.2)
      @sink = sink
      @poll_interval = poll_interval
      @running = true
    end

    def stop
      @running = false
    end

    def run
      reconciler = Reconciler.new
      dispatcher = Dispatcher.new(@sink)
      trap("TERM") { stop }
      trap("INT") { stop }

      while @running
        reconciler.run_once
        dispatcher.deliver_once
        sleep @poll_interval
      end

      # Return live handles so the caller (or a supervising process) owns
      # shutdown. All state is already durable in Postgres, so simply dropping
      # these on a hard kill is also safe — a replacement worker resumes.
      { reconciler: reconciler, dispatcher: dispatcher }
    end
  end
end
