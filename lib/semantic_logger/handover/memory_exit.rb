module SemanticLogger
  module Handover
    # Reference in-memory exit for the handover protocol.
    #
    # It is a normal `SemanticLogger::Subscriber` (so it can be registered with
    # `SemanticLogger.add_appender(appender: exit, async: true)` exactly like a real alert
    # destination) and additionally speaks the receipt side of the protocol:
    #
    # * every `#log` appends an independent record to `#records` / `#tokens`, the exit's own
    #   committed sequence, and reports acceptance to its `Ledger`;
    # * by default it returns a success receipt immediately; tokens listed in `delay_ack:` keep
    #   their receipt until `#deliver_delayed!`, modelling a late result after shutdown began;
    # * `#close` records the close and runs `on_close`, which the scenario uses to log one new
    #   event from the closing exit's callback (that event must route to the current generation);
    # * `prepare_error:` makes `#prepare_for_handover!` fail, modelling a candidate that is not
    #   ready so the switch must keep the old exit.
    #
    # The class is thread safe: with `async: true`, `#log` and `#close` run on the exit's own
    # worker thread while the scenario thread reads the sequences and releases delayed receipts.
    class MemoryExit < SemanticLogger::Subscriber
      # One entry in this exit's independent sequence. `kind` is `:write` for an accepted event
      # and `:close` for the close lifecycle record.
      Record = Struct.new(:kind, :index, :token, :message, :level, :entry_seq, :entered_at,
                          :at, :thread, :detail, keyword_init: true)

      attr_reader :records, :receipts, :delayed_tokens
      attr_accessor :on_close, :prepare_error, :close_error, :auto_ack

      def initialize(name: "memory-exit", ledger: nil, delay_ack: [], auto_ack: true,
                     prepare_error: nil, close_error: nil, **options)
        super(**options)
        self.name          = name
        @ledger            = ledger
        @handover_generation = nil
        @delay_ack         = Array(delay_ack).map { |token| token.to_s }
        @auto_ack          = auto_ack
        @prepare_error     = prepare_error
        @close_error       = close_error
        @records           = []
        @receipts          = []
        @delayed_tokens    = []
        @mutex             = Mutex.new
        @prepared          = false
        @closed            = false
      end

      # Called by `Switch#register` / `Switch#replace!` to bind this instance to its generation.
      def bind_handover!(ledger, generation)
        @ledger             = ledger
        @handover_generation = generation
      end

      def handover_generation
        @handover_generation
      end

      def prepared?
        @prepared
      end

      def closed?
        @closed
      end

      # Candidate readiness probe. A failure here aborts the switch before any registry change.
      def prepare_for_handover!
        @prepared = true
        raise prepare_failure if @prepare_error
        true
      end

      # Accept one event: commit it to this exit's own sequence, tell the ledger it was received,
      # then emit its receipt unless this token is scripted to acknowledge late.
      def log(log)
        token  = token_for(log)
        record = Record.new(
          kind: :write,
          index: write_count,
          token: token,
          message: log.message,
          level: log.level,
          entry_seq: log.respond_to?(:handover_entry_seq) ? log.handover_entry_seq : nil,
          entered_at: log.respond_to?(:handover_entry_at) ? log.handover_entry_at : nil,
          at: Time.now,
          thread: Thread.current.name || Thread.current.object_id.to_s
        )
        synchronize { @records << record }
        @ledger&.receive(token: token, from: self, summary: log.message,
                         entry_seq: record.entry_seq, entered_at: record.entered_at)

        if @auto_ack && !@delay_ack.include?(token)
          acknowledge(token)
        else
          synchronize { @delayed_tokens << token unless @delayed_tokens.include?(token) }
        end
        token
      end

      # Emit a success receipt for one event. When called for a held token after the switch this
      # is the old exit's late result; the ledger decides whether it may settle its ticket.
      def acknowledge(token, ok: true, detail: nil)
        token   = token.to_s
        receipt = {token: token, ok: ok, at: Time.now,
                   generation: @handover_generation&.id, detail: detail}
        synchronize { @receipts << receipt }
        @ledger&.acknowledge(token, from: self, receipt: receipt, ok: ok)
        receipt
      end

      # Deliver held receipts: all of them, or just `token`. Returns the tokens delivered.
      def deliver_delayed!(token = nil)
        tokens =
          if token
            [token.to_s]
          else
            synchronize { @delayed_tokens.dup }
          end
        tokens.each do |held|
          synchronize { @delayed_tokens.delete(held) }
          acknowledge(held, detail: {late: true})
        end
        tokens
      end

      alias deliver_late_acks! deliver_delayed!

      # Close this exit: record the lifecycle point, fail if scripted to, then run the close
      # callback (the scenario logs a new event from there, which the protocol routes onward).
      def close
        synchronize do
          @records << Record.new(
            kind: :close, index: @records.size, token: nil, message: nil, level: nil,
            entry_seq: nil, entered_at: nil, at: Time.now,
            thread: Thread.current.name || Thread.current.object_id.to_s
          )
          @closed = true
        end
        if @close_error
          raise close_failure
        end
        @on_close&.call(self)
      end

      # The independent committed sequence of write records.
      def write_records
        synchronize { @records.select { |record| record.kind == :write } }
      end

      def close_records
        synchronize { @records.select { |record| record.kind == :close } }
      end

      def tokens
        write_records.map(&:token)
      end

      def messages
        write_records.map(&:message)
      end

      def write_count
        synchronize { @records.count { |record| record.kind == :write } }
      end

      def receipt_tokens
        synchronize { @receipts.map { |receipt| receipt[:token] } }
      end

      # Wait (with a deadline) until at least `count` writes are committed to this exit.
      def wait_for_writes(count, timeout: 5.0)
        deadline = Time.now + timeout
        loop do
          return true if write_count >= count

          sleep(0.005)
          return false if Time.now >= deadline
        end
      end

      # Wait until `token` appears in this exit's committed sequence.
      def wait_for_token(token, timeout: 5.0)
        deadline = Time.now + timeout
        loop do
          return true if tokens.include?(token.to_s)

          sleep(0.005)
          return false if Time.now >= deadline
        end
      end

      private

      def synchronize(&block)
        @mutex.synchronize(&block)
      end

      def prepare_failure
        @prepare_error.is_a?(Exception) ? @prepare_error : RuntimeError.new(@prepare_error.to_s)
      end

      def close_failure
        @close_error.is_a?(Exception) ? @close_error : RuntimeError.new(@close_error.to_s)
      end

      # Event identity: an explicit `event_id` payload key (the reviewable convention), a token
      # captured via `Log#capture(:handover_token)`, or a per-Log fallback unique within the run.
      def token_for(log)
        payload = log.payload
        token   = payload&.fetch(:event_id, nil) || payload&.fetch("event_id", nil)
        return token.to_s unless token.nil? || token.to_s.empty?

        captured = log.captured(:handover_token)
        return captured.to_s if captured

        "log-#{log.object_id}"
      end
    end
  end
end
