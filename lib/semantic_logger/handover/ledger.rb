# frozen_string_literal: true
# Extracted collaborator of the Semantic Logger appender handover protocol (see handover.rb).
module SemanticLogger
  module Handover
    # Audit ledger for one logical route. Keeps the generation records, event tickets, receipt
    # log, rejected late results, and the ordered protocol trail. All reads and writes are
    # mutex protected; the control plane is not on the logging hot path.
    class Ledger
      # One event known to the route. It is bound to the generation (exit instance) that
      # accepted it, and that binding never changes.
      Ticket = Struct.new(:token, :summary, :entry_seq, :entered_at, :generation,
                          :state, :receipt, :ack_at, :late, :occurrences, :notes,
                          keyword_init: true) do
        def acknowledged?
          state == :acked
        end
      end

      # One receipt accepted by the ledger, in acceptance order. `duplicate` marks a repeated
      # receipt for an already acknowledged ticket; it never re-marks the ticket.
      Receipt = Struct.new(:token, :generation_id, :ok, :at, :late, :duplicate, :detail,
                           keyword_init: true)

      # A result that could not settle a ticket: an unknown token, or a receipt from an
      # instance that never owned the event. Retained for review instead of discarded.
      StrayReceipt = Struct.new(:kind, :token, :reported_by, :expected_generation_id,
                                :receipt, :at, keyword_init: true)

      attr_reader :route_name, :tickets, :receipts, :stray_receipts, :audit
      attr_accessor :listener

      def initialize(route_name, listener: nil)
        @route_name     = route_name
        @listener       = listener
        @mutex          = Mutex.new
        @tickets        = {}
        @receipts       = []
        @stray_receipts = []
        @audit          = []
        @audit_sequence = 0
        @generation_seq = 0
      end

      # Build the next generation record for this route.
      def new_generation(sink:, role:)
        Generation.new(id: "G#{next_generation_seq}", route: route_name, sink: sink, role: role)
      end

      # Record that an exit accepted an event. The ticket is bound to the reporting exit's
      # generation. A repeated acceptance by the same generation counts an occurrence; an
      # acceptance by another generation is recorded as a cross-delivery note and does not
      # rebind the ticket.
      def receive(token:, from:, summary: nil, entry_seq: nil, entered_at: nil)
        generation  = generation_of(from)
        ticket      = nil
        audit_event = nil
        @mutex.synchronize do
          token_key = token.to_s
          ticket    = @tickets[token_key]
          if ticket.nil?
            ticket = Ticket.new(
              token: token_key, summary: summary, entry_seq: entry_seq, entered_at: entered_at,
              generation: generation, state: :received, receipt: nil, ack_at: nil,
              late: false, occurrences: 1, notes: []
            )
            @tickets[token_key] = ticket
            audit_event = audit_locked(:event_received, token: token_key, generation: generation&.id)
          elsif ticket.generation.equal?(generation)
            ticket.occurrences += 1
          else
            ticket.notes << "received again by #{generation&.id} after binding to #{ticket.generation.id}"
            audit_event = audit_locked(:cross_delivery, token: token_key,
                                       bound_to: ticket.generation.id, reported_by: generation&.id)
          end
        end
        notify(audit_event) if audit_event
        ticket
      end

      # Apply a receipt reported by an exit. A receipt settles only a ticket bound to that same
      # generation. Returns:
      #   :acked    - the ticket was pending and is now acknowledged;
      #   :duplicate - the ticket was already acknowledged (the receipt is logged, not re-applied);
      #   :stray    - no such ticket, or the reporting instance did not own the event.
      def acknowledge(token, from:, receipt: nil, ok: true)
        generation  = generation_of(from)
        result      = nil
        audit_event = nil
        @mutex.synchronize do
          ticket = @tickets[token.to_s]
          if ticket.nil?
            stray = StrayReceipt.new(kind: :unknown_token, token: token.to_s,
                                     reported_by: generation&.id, expected_generation_id: nil,
                                     receipt: receipt, at: Time.now)
            @stray_receipts << stray
            audit_event = audit_locked(:stray_receipt, kind: stray.kind, token: token.to_s,
                                       reported_by: generation&.id)
            result = :stray
          elsif !ticket.generation.equal?(generation)
            stray = StrayReceipt.new(kind: :wrong_generation, token: token.to_s,
                                     reported_by: generation&.id,
                                     expected_generation_id: ticket.generation.id,
                                     receipt: receipt, at: Time.now)
            @stray_receipts << stray
            audit_event = audit_locked(:stray_receipt, kind: stray.kind, token: token.to_s,
                                       reported_by: generation&.id, expected: ticket.generation.id)
            result = :stray
          elsif ticket.acknowledged?
            @receipts << Receipt.new(token: ticket.token, generation_id: generation.id, ok: ok,
                                     at: Time.now, late: ticket.late, duplicate: true, detail: receipt)
            audit_event = audit_locked(:duplicate_ack, token: ticket.token, generation: generation.id)
            result = :duplicate
          else
            # A receipt arriving while its generation is draining/closed is a genuine late result.
            late = %i[draining closed close_failed].include?(generation.status)
            ticket.state   = :acked
            ticket.receipt = receipt
            ticket.ack_at  = Time.now
            ticket.late    = late
            @receipts << Receipt.new(token: ticket.token, generation_id: generation.id, ok: ok,
                                     at: ticket.ack_at, late: late, duplicate: false, detail: receipt)
            audit_event = audit_locked(:receipt_acked, token: ticket.token,
                                       generation: generation.id, late: late)
            result = :acked
          end
        end
        notify(audit_event) if audit_event
        result
      end

      # Tickets with no terminal receipt from their owning generation, in acceptance order.
      def unacked
        @mutex.synchronize { @tickets.values.reject(&:acknowledged?) }
      end

      # Tokens of the events that no exit of this route has confirmed.
      def unacked_tokens
        unacked.map(&:token)
      end

      def ticket(token)
        @mutex.synchronize { @tickets[token.to_s] }
      end

      # Append one protocol occurrence to the reviewable trail and notify the listener.
      def audit!(type, **details)
        event = nil
        @mutex.synchronize { event = audit_locked(type, **details) }
        notify(event)
        event
      end

      # The ordered audit trail as plain hashes, safe to print, log, or serialize.
      def trail
        @mutex.synchronize { @audit.map(&:dup) }
      end

      def summary
        @mutex.synchronize do
          tickets = @tickets.values
          {
            route: route_name,
            events: tickets.size,
            acked: tickets.count(&:acknowledged?),
            unacked: tickets.count { |ticket| !ticket.acknowledged? },
            receipts: @receipts.size,
            stray_receipts: @stray_receipts.size
          }
        end
      end

      private

      def next_generation_seq
        @generation_seq += 1
      end

      def generation_of(from)
        return from if from.is_a?(Generation)

        from&.respond_to?(:handover_generation) ? from.handover_generation : nil
      end

      def audit_locked(type, **details)
        @audit_sequence += 1
        event = {n: @audit_sequence, at: Time.now,
                 monotonic: Process.clock_gettime(Process::CLOCK_MONOTONIC), type: type}.merge(details)
        @audit << event
        event
      end

      def notify(event)
        @listener&.call(event)
      rescue StandardError
        # A reporting listener must never break the logging pipeline or the switch.
        nil
      end
    end
  end
end
