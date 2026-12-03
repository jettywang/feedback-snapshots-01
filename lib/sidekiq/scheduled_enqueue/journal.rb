# frozen_string_literal: true

require "sidekiq/scheduled_enqueue/state"

module Sidekiq
  module ScheduledEnqueue
    # The claim journal (a local outbox ledger). One entry is created per job
    # reserved from a scheduled set, in claim order. Every subsequent boundary
    # crossing appends a timestamped transition so the final ledger is enough
    # evidence to diagnose each job locally without inspecting the store.
    class Journal
      Transition = Struct.new(:seq, :at, :state, :detail) do
        def to_h
          {seq: seq, at: at, state: state, detail: detail}
        end
      end

      Entry = Struct.new(:position, :jid, :set_name, :queue, :score, :member_json, :state, :transitions) do
        def to_h
          {
            position: position,
            jid: jid,
            set: set_name,
            queue: queue,
            score: score,
            state: state,
            transitions: transitions.map(&:to_h)
          }
        end
      end

      def initialize
        @entries = {}
        @order = []
        @clock = 0
      end

      # Record the planned dequeue of a job. Raises if the same jid is claimed
      # twice so claim order can never be silently overwritten.
      def claim(set_name, position, score, member)
        member_json = member.is_a?(String) ? member : Sidekiq.dump_json(member)
        payload = Sidekiq.load_json(member_json)
        jid = payload.fetch("jid")
        raise ArgumentError, "jid #{jid.inspect} already claimed at position #{@entries[jid]&.position}" if @entries.key?(jid)

        entry = Entry.new(position, jid, set_name, payload["queue"].to_s, score.to_f, member_json, State::PLANNED, [])
        @entries[jid] = entry
        @order << jid
        transition(jid, State::PLANNED, "claimed from #{set_name} at position #{position}")
        entry
      end

      def transition(jid, state, detail = nil)
        entry = fetch(jid)
        @clock += 1
        entry.state = state
        entry.transitions << Transition.new(@clock, monotonic, state, detail)
        state
      end

      def record_error(jid, state, error)
        transition(jid, state, "#{error.class}: #{error.message}")
      end

      # Remove a speculative ENQUEUED transition when a before-write fault
      # proves the write command never reached the store. Keeps the trail
      # truthful: a failed-before-write job shows no "write issued" evidence.
      def rewind_issued(jid)
        entry = fetch(jid)
        entry.transitions.pop if entry.transitions.last&.state == State::ENQUEUED
      end

      def [](jid)
        @entries[jid]
      end

      def fetch(jid)
        @entries.fetch(jid) { raise KeyError, "no journal entry for jid=#{jid.inspect}" }
      end

      # Entries in the exact order jobs were claimed.
      def entries
        @order.map { |jid| @entries[jid] }
      end

      def jids
        @order.dup
      end

      def in_state(state)
        entries.select { |entry| entry.state == state }
      end

      # Jobs whose write result is still unknown and therefore need a
      # reconciliation probe before a fresh attempt.
      def pending_reconciliation
        in_state(State::RECEIPT_MISSING)
      end

      def to_h
        {order: @order.dup, entries: entries.map(&:to_h)}
      end

      # A compact, human-readable report suitable for local diagnostics.
      def report
        lines = []
        entries.each do |entry|
          lines << "##{entry.position} jid=#{entry.jid} queue=#{entry.queue} state=#{entry.state}"
          entry.transitions.each { |t| lines << "    #{t.state.ljust(22)} #{t.detail}" }
        end
        lines.join("\n")
      end

      private

      def monotonic
        ::Process.clock_gettime(::Process::CLOCK_MONOTONIC, :millisecond)
      end
    end
  end
end
