# frozen_string_literal: true

require "faktory/manager"

module Faktory
  class Launcher
    include Util

    attr_accessor :manager

    # Default BEAT cadence.  Two seconds keeps broker-side retirement and
    # quiet/terminate signal detection within the handover drill bound.
    # Override per process with FAKTORY_HEARTBEAT_INTERVAL or
    # options[:heartbeat_interval] (seconds).
    DEFAULT_HEARTBEAT_INTERVAL = 2.0
    HEARTBEAT_JOIN_TIMEOUT = 2.0
    HEARTBEAT_SLEEP_SLICE = 0.25

    def initialize(options)
      merged_options = Faktory.options.merge(options)
      @manager = Faktory::Manager.new(merged_options)
      @current_state = nil
      @options = merged_options
      @heartbeat_thread = nil
      @heartbeat_stop = false
      @heartbeat_client = nil
      @heartbeat_failures = 0
    end

    def run
      @heartbeat_stop = false
      @heartbeat_thread = safe_thread("heartbeat", &method(:heartbeat))
      @manager.start
    end

    # Stops this instance from processing any more jobs,
    def quiet
      @current_state = "quiet"
      @manager.quiet
    end

    # Shuts down the process.  This method does not
    # return until all work is complete and cleaned up.
    # It can take up to the timeout to complete.
    def stop
      deadline = Time.now + @options[:timeout]

      @current_state = "terminate"
      @manager.quiet
      @manager.stop(deadline)
      shutdown_heartbeat
      deregister_from_broker
    end

    def stopping?
      @current_state == "terminate"
    end

    def quiet?
      @current_state == "quiet"
    end

    # Retained for compatibility; the procline is built directly per tick so
    # repeated reloads in one process do not accumulate stale title procs.
    PROCTITLES = []

    attr_reader :heartbeat_thread

    private unless $TESTING

    def heartbeat_interval
      raw = @options[:heartbeat_interval] || ENV["FAKTORY_HEARTBEAT_INTERVAL"]
      value = raw.to_f
      value = DEFAULT_HEARTBEAT_INTERVAL if value.nan? || value <= 0
      [[value, HEARTBEAT_SLEEP_SLICE].max, 300.0].min
    end

    def heartbeat
      until @heartbeat_stop
        update_proctitle
        beat_once
        sleep_heartbeat(heartbeat_interval)
      end
    rescue Exception => ex # rubocop:disable Lint/RescueException
      Faktory.logger.warn("Heartbeat thread exited: #{ex.class}: #{ex.message}")
    end

    def beat_once
      # A dedicated connection keeps BEAT independent of the fetch/ack pool
      # and lets this generation close its own socket on reload.
      @heartbeat_client ||= Faktory::Client.new
      result = @heartbeat_client.beat(@current_state, "rss_kb" => memory_usage(::Process.pid))
      @heartbeat_failures = 0
      handle_beat_result(result)
    rescue StandardError => ex
      @heartbeat_failures += 1
      if @heartbeat_failures <= 3 || (@heartbeat_failures % 30).zero?
        Faktory.logger.warn("Faktory heartbeat failed (#{@heartbeat_failures}): #{ex.class}: #{ex.message}")
      end
      close_heartbeat_client
    end

    def handle_beat_result(result)
      case result
      when "OK"
        # all good
      when "terminate"
        # During a local stop the heartbeat may still tick once while the
        # manager drains and report current_state=terminate; do not re-trigger
        # the shutdown signal from the echoed state.
        return if stopping?
        Faktory.logger.info "Faktory requested terminate; shutting down"
        ::Process.kill("TERM", $$)
      when "quiet"
        return if stopping? || quiet?
        Faktory.logger.info "Faktory requested quiet; no longer accepting new work"
        ::Process.kill("TSTP", $$)
      else
        Faktory.logger.warn "Got unexpected BEAT: #{result}"
      end
    end

    # Interruptible wait so #stop retires the heartbeat generation within a
    # fraction of a second instead of waiting out a full interval.
    def sleep_heartbeat(seconds)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
      until @heartbeat_stop
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break if remaining <= 0
        sleep([HEARTBEAT_SLEEP_SLICE, remaining].min)
      end
    end

    def update_proctitle
      title = [
        ["faktory-worker", Faktory::VERSION, @options[:tag]].compact.join(" "),
        "[#{Processor.busy_count} of #{@options[:concurrency]} busy]",
        ("stopping" if stopping?),
        ("quiet" if quiet?)
      ].compact.join(" ")
      $0 = title
    end

    def shutdown_heartbeat
      @heartbeat_stop = true
      thread = @heartbeat_thread
      thread.join(HEARTBEAT_JOIN_TIMEOUT) if thread && thread != Thread.current
      close_heartbeat_client
      @heartbeat_thread = nil
    end

    def close_heartbeat_client
      client = @heartbeat_client
      @heartbeat_client = nil
      client&.close
    end

    # Tell the broker this generation is gone.  A final terminate BEAT is best
    # effort; closing the pool sends END on every remaining connection and the
    # server removes the wid once its last connection ends gracefully, which
    # makes retirement observable well under the two-second drill bound.
    def deregister_from_broker
      begin
        Faktory.server { |conn| conn.beat("terminate", "rss_kb" => memory_usage(::Process.pid)) }
      rescue StandardError
        nil
      end
      Faktory.close_server_pool
    rescue StandardError => ex
      Faktory.logger.warn("Error deregistering worker from Faktory: #{ex.class}: #{ex.message}")
    end

    MEMORY_GRABBER = case RUBY_PLATFORM
    when /linux/
      ->(pid) {
        IO.readlines("/proc/#{$$}/status").each do |line|
          next unless line.start_with?("VmRSS:")
          break line.split[1].to_i
        end
      }
    when /darwin|bsd/
      ->(pid) {
        `ps -o pid,rss -p #{pid}`.lines.last.split.last.to_i
      }
    else
      ->(pid) { 0 }
    end

    def memory_usage(pid)
      MEMORY_GRABBER.call(pid)
    rescue StandardError
      # RSS is optional telemetry; a restricted /proc or missing ps must never
      # prevent a heartbeat from being sent.
      0
    end
  end
end
