require_relative "test_helper"

# Acceptance scenario for the online appender handover protocol
# (SemanticLogger::Handover::Switch, see lib/semantic_logger/handover.rb).
#
# It reproduces the required reviewable scenario against the real pipeline:
# two in-memory exits sharing the name "alerts", registered before and after the switch;
# the old exit delays the receipt of the last alert; its close callback logs one new event
# that must reach the current (new) exit; and a candidate whose preparation fails leaves the
# old exit receiving. Every assertion is on the events actually committed to each exit's own
# sequence, the ledger receipts, and the independent sequences of the separate exits.
class HandoverSwitchTest < Minitest::Test
  SCENARIO_TOKENS = %w[
    alert-1 alert-2 alert-3 alert-last close-callback after-1
  ].freeze

  def setup
    SemanticLogger.default_level = :trace
    @switches        = []
    @extra_appenders = []
    @logger          = SemanticLogger["HandoverSwitchTest"]
    # Drain the Minitest reporter's START entry (logged just before setup) so the async main
    # queue cannot deliver harness logs to exits a test registers afterwards.
    SemanticLogger.flush
  end

  def teardown
    proxies = @switches.flat_map { |switch| switch.generations.map(&:proxy) }
    proxies.concat(@extra_appenders).compact.uniq.each do |appender|
      SemanticLogger.remove_appender(appender) rescue nil
    end
    SemanticLogger.flush rescue nil
  end

  def test_full_handover_scenario_boundary_receipts_and_independent_sequences
    switch = SemanticLogger.handover("alerts")
    @switches << switch

    # The old exit is registered first, under the logical name "alerts". It is the alert route
    # at :warn level, so info-level harness/probe entries never reach its sequence. Its last
    # alert keeps its success receipt delayed until after the switch and close.
    old_exit = SemanticLogger::Handover::MemoryExit.new(
      name: "alerts", level: :warn, delay_ack: ["alert-last"]
    )
    old_generation = switch.register(old_exit, async: true)
    assert_instance_of SemanticLogger::Appender::Async, old_generation.proxy
    assert_equal "alerts", old_generation.proxy.name
    assert_equal :warn, old_generation.proxy.level
    assert_same old_exit, old_generation.sink

    # Another, ordinary appender keeps receiving throughout, with its own unfiltered sequence.
    witness = add_recording_appender

    # A plain filtered appender proves ordinary per-appender Proc filtering keeps working across
    # the switch (evaluated by Appenders#log through Subscriber#should_log?).
    kept = add_recording_appender(filter: ->(log) { log.message.to_s.include?("KEEP") })

    # Pre-handover alerts (all :warn, the route's level): three acknowledged at once, the last
    # one accepted but unconfirmed. The info probes below are rejected by the alert route's level
    # but still reach the KEEP-filtered appender.
    %w[alert-1 alert-2 alert-3].each do |token|
      @logger.warn("pre-handover #{token}", event_id: token)
    end
    @logger.warn("pre-handover last alert", event_id: "alert-last")
    @logger.info("filtered noise before", event_id: "noise-before")
    @logger.info("KEEP before the boundary", event_id: "keep-before")

    assert_equal true, old_exit.wait_for_writes(4), "old exit did not commit all four pre-handover alerts"
    SemanticLogger.flush

    # The old exit's independent sequence is exactly the four events that entered before the cut.
    assert_equal %w[alert-1 alert-2 alert-3 alert-last], old_exit.tokens
    assert_equal [true, true, true, true], old_exit.write_records.map { |record| !record.entry_seq.nil? }
    entry_seqs = old_exit.write_records.map(&:entry_seq)
    assert_equal entry_seqs.sort, entry_seqs, "chain-entry sequences must be ordered on the old sequence"

    # Receipts so far: the first three are confirmed by the old generation; the last alert is
    # already accepted by the old exit but has no receipt yet, and is queryable as unacked.
    assert_equal %w[alert-1 alert-2 alert-3], acknowledged_tokens(switch.ledger)
    assert_equal ["alert-last"], switch.unacked_tokens
    assert_equal %w[alert-1 alert-2 alert-3], old_exit.receipt_tokens

    # The old exit's close callback writes a new log line. It runs on the old exit's worker while
    # the old proxy is being closed, after the fence has moved routing to the new generation.
    old_exit.on_close = ->(_exit) { @logger.warn("old close callback writes a new event", event_id: "close-callback") }

    # The candidate is a second in-memory exit with the SAME name and the same :warn route
    # level, prepared before registration.
    new_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts", level: :warn)
    outcome  = switch.replace!(new_exit)

    assert_predicate(
      outcome, :ok?,
      "handover failed at #{outcome.stage}: #{outcome.error&.class}: #{outcome.error&.message}"
    )
    assert_equal :switched, switch.state
    assert_equal "G1", outcome.old_generation.id
    assert_equal "G2", outcome.current_generation.id
    assert_same old_exit, outcome.old_generation.sink
    assert_same new_exit, outcome.current_generation.sink
    assert_equal true, outcome.old_generation.close_confirmed, "old close confirmation missing"
    assert_equal :closed, outcome.old_generation.status
    assert_equal :active, outcome.current_generation.status

    # The close-callback event is committed to the NEW exit, not the old one.
    SemanticLogger.flush
    assert_equal true, new_exit.wait_for_token("close-callback"), "new exit did not receive the close-callback event"

    # One more :warn event after the boundary to fix the post-handover sequence.
    @logger.warn("post-handover event", event_id: "after-1")
    @logger.info("filtered noise after", event_id: "noise-after")
    @logger.info("KEEP after the boundary", event_id: "keep-after")
    SemanticLogger.flush
    assert_equal true, new_exit.wait_for_token("after-1"), "new exit did not receive the post-handover event"

    # --- The partition: which instance owns which events, from the actual committed sequences.
    assert_equal %w[alert-1 alert-2 alert-3 alert-last], old_exit.tokens,
                 "old exit must keep exactly the pre-boundary alerts"
    assert_equal %i[write write write write close], old_exit.records.map(&:kind),
                 "old sequence ends with its close record and never sees the callback/new events"
    assert_equal %w[close-callback after-1], new_exit.tokens,
                 "new exit owns exactly the post-boundary events, including the close callback"

    # The independent third exit (another appender) received the whole scenario in chain order.
    witness_order = witness.tokens.select { |token| SCENARIO_TOKENS.include?(token) }
    assert_equal SCENARIO_TOKENS, witness_order,
                 "the other appender must keep receiving every event in order across the switch"

    # The filtered appender applied its Proc filter both before and after the switch; noise never
    # reached it and the KEEP events did.
    assert_equal %w[keep-before keep-after], kept.tokens
    refute_includes kept.tokens, "noise-before"
    refute_includes kept.tokens, "noise-after"

    # The two exits share the registered name but are distinct instance generations.
    assert_equal "alerts", old_exit.name
    assert_equal "alerts", new_exit.name
    refute_equal old_exit.object_id, new_exit.object_id
    generation_report = switch.report[:generations]
    assert_equal %w[G1 G2], generation_report.map { |generation| generation[:id] }
    assert_equal ["alerts", "alerts"], generation_report.map { |generation| generation[:name] }

    # The boundary is recorded against chain-entry sequencing and the two generations.
    boundary = outcome.boundary
    assert_equal 1, boundary.number
    assert_equal "G1", boundary.old_generation_id
    assert_equal "G2", boundary.new_generation_id
    assert_operator boundary.entry_sequence_at_submit, :>, 0
    assert_operator boundary.entry_sequence_at_commit, :>=, boundary.entry_sequence_at_submit
    boundary_event = switch.trail.find { |event| event[:type] == :boundary_committed }
    assert_equal "G1", boundary_event[:old]
    assert_equal "G2", boundary_event[:new]

    # --- The old exit's delayed receipt arrives now, after close: it may settle only its own
    # historical ticket (alert-last, bound to G1), and is marked late.
    delivered = old_exit.deliver_delayed!("alert-last")
    assert_equal ["alert-last"], delivered
    last_ticket = switch.ledger.ticket("alert-last")
    assert_equal :acked, last_ticket.state
    assert_same outcome.old_generation, last_ticket.generation
    assert_predicate last_ticket, :late
    assert_equal [], switch.unacked_tokens
    late_receipt = switch.ledger.receipts.find { |receipt| receipt.token == "alert-last" && !receipt.duplicate }
    assert(late_receipt.late)
    assert_equal "G1", late_receipt.generation_id
    # The old exit's own receipt sequence now holds the delayed confirmation too.
    assert_equal %w[alert-1 alert-2 alert-3 alert-last], old_exit.receipt_tokens

    # --- A late result from the OLD instance for an event it never received (the close callback,
    # which the new generation owns) is rejected as a stray and cannot change the new ticket.
    stray_result = switch.ledger.acknowledge("close-callback", from: old_exit, receipt: {simulated: true})
    assert_equal :stray, stray_result
    stray = switch.ledger.stray_receipts.last
    assert_equal :wrong_generation, stray.kind
    assert_equal "close-callback", stray.token
    assert_equal "G1", stray.reported_by
    assert_equal "G2", stray.expected_generation_id

    callback_ticket = switch.ledger.ticket("close-callback")
    assert_equal :acked, callback_ticket.state
    assert_same outcome.current_generation, callback_ticket.generation
    callback_receipts = switch.ledger.receipts.select do |receipt|
      receipt.token == "close-callback" && !receipt.duplicate
    end
    assert_equal 1, callback_receipts.size
    assert_equal "G2", callback_receipts.first.generation_id

    # A repeated receipt for an already confirmed old event is idempotent: retry does not
    # re-mark or duplicate the confirmation.
    assert_equal :duplicate, switch.ledger.acknowledge("alert-1", from: old_exit)
    assert_equal 1, switch.ledger.receipts.count { |receipt| receipt.token == "alert-1" && !receipt.duplicate }

    # A receipt for an unknown event is also retained as a stray rather than creating state.
    assert_equal :stray, switch.ledger.acknowledge("never-received-event", from: old_exit)
    assert_equal 2, switch.ledger.stray_receipts.size

    # The audit trail names every protocol stage the review asks for.
    trail_types = switch.trail.map { |event| event[:type] }
    %i[prepare_started prepare_succeeded boundary_committed
       old_close_started old_close_confirmed receipt_acked stray_receipt duplicate_ack].each do |type|
      assert_includes trail_types, type, "audit trail missing #{type}: #{trail_types.inspect}"
    end

    # The ledger summary reconciles the scenario.
    summary = switch.ledger.summary
    assert_equal 6, summary[:events], "six route events have tickets (four old + callback + after)"
    assert_equal 6, summary[:acked]
    assert_equal 0, summary[:unacked]
    assert_operator summary[:stray_receipts], :>=, 2
  end

  def test_failed_candidate_preparation_leaves_old_exit_receiving
    switch = SemanticLogger.handover("alerts-prep-fail")
    @switches << switch

    old_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts-prep-fail", level: :warn)
    old_generation = switch.register(old_exit, async: true)

    @logger.warn("before candidate", event_id: "of-1")
    assert_equal true, old_exit.wait_for_token("of-1"), "old exit should receive before the failed preparation"
    SemanticLogger.flush
    assert_equal ["of-1"], old_exit.tokens

    # Candidate readiness fails before registration: the old route must remain active and keep
    # receiving every later event; the candidate must never be registered or receive anything.
    failing_candidate = SemanticLogger::Handover::MemoryExit.new(
      name: "alerts-prep-fail", level: :warn,
      prepare_error: RuntimeError.new("candidate endpoint refused connection")
    )
    outcome = switch.replace!(failing_candidate)

    assert_predicate outcome, :failed?
    assert_equal :prepare, outcome.stage
    assert_includes outcome.error.message, "candidate endpoint refused connection"
    assert_equal "G1", switch.active_generation.id
    assert_equal :prepare_failed, outcome.current_generation.status
    assert_nil outcome.current_generation.proxy
    refute_includes SemanticLogger.appenders, failing_candidate
    assert_equal [], failing_candidate.tokens
    assert_empty failing_candidate.records

    @logger.warn("after failed preparation", event_id: "of-2")
    SemanticLogger.flush
    assert_equal true, old_exit.wait_for_token("of-2"), "old exit must keep receiving after preparation failure"
    assert_equal %w[of-1 of-2], old_exit.tokens
    assert_equal true, old_generation.proxy.active?

    assert_includes switch.trail.map { |event| event[:type] }, :prepare_failed
    refute_includes switch.trail.map { |event| event[:type] }, :boundary_committed
    assert_equal [], switch.unacked_tokens # the healthy old exit acknowledged both events
  end

  def test_prepare_block_failure_also_rolls_back_to_old_exit
    switch = SemanticLogger.handover("alerts-block-fail")
    @switches << switch

    old_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts-block-fail", level: :warn)
    switch.register(old_exit, async: true)
    @logger.warn("block-case-1", event_id: "bf-1")
    assert_equal true, old_exit.wait_for_token("bf-1")

    candidate = SemanticLogger::Handover::MemoryExit.new(name: "alerts-block-fail", level: :warn)
    outcome = switch.replace!(candidate) do |_candidate|
      raise ArgumentError, "readiness probe failed"
    end

    assert_predicate outcome, :failed?
    assert_equal :prepare, outcome.stage
    assert_kind_of ArgumentError, outcome.error
    assert_equal "G1", switch.active_generation.id
    refute_includes SemanticLogger.appenders, candidate
    assert_equal [], candidate.tokens

    @logger.warn("block-case-2", event_id: "bf-2")
    SemanticLogger.flush
    assert_equal true, old_exit.wait_for_token("bf-2")
    assert_equal %w[bf-1 bf-2], old_exit.tokens
  end

  def test_unacked_events_are_queryable_until_a_receipt_arrives
    switch = SemanticLogger.handover("alerts-unacked")
    @switches << switch

    # auto_ack: false means every accepted event waits for an explicit receipt.
    old_exit = SemanticLogger::Handover::MemoryExit.new(name: "alerts-unacked", level: :warn, auto_ack: false)
    switch.register(old_exit, async: true)

    @logger.warn("pending one", event_id: "pending-1")
    @logger.warn("pending two", event_id: "pending-2")
    assert_equal true, old_exit.wait_for_writes(2)
    SemanticLogger.flush

    assert_equal %w[pending-1 pending-2].sort, switch.unacked_tokens.sort
    assert_equal 2, switch.ledger.unacked.size
    assert_equal :received, switch.ledger.ticket("pending-1").state

    old_exit.deliver_delayed!("pending-1")
    assert_equal ["pending-2"], switch.unacked_tokens
    assert_equal :acked, switch.ledger.ticket("pending-1").state
    assert_equal :received, switch.ledger.ticket("pending-2").state

    old_exit.deliver_delayed!("pending-2")
    assert_equal [], switch.unacked_tokens
    assert_equal :acked, switch.ledger.ticket("pending-2").state
  end

  def test_normal_level_and_proc_filtering_continue_without_a_switch
    proc_filtered = add_recording_appender(filter: ->(log) { log.message.to_s.include?("KEEP") })
    level_filtered = add_recording_appender(level: :error)

    @logger.info("info is below the appender level")
    @logger.warn("warn is below the appender level")
    @logger.warn("KEEP passes the proc filter")
    @logger.error("KEEP error passes both")
    @logger.fatal("fatal passes the level")
    SemanticLogger.flush

    assert_equal ["KEEP passes the proc filter", "KEEP error passes both"], proc_filtered.messages
    assert_equal ["KEEP error passes both", "fatal passes the level"], level_filtered.messages
  end

  private

  def add_recording_appender(filter: nil, level: nil)
    appender = SemanticLogger::Handover::MemoryExit.new(name: "recording-#{object_id}", filter: filter, level: level)
    @extra_appenders << SemanticLogger.add_appender(appender: appender)
    appender
  end

  def acknowledged_tokens(ledger)
    ledger.tickets.values.select(&:acknowledged?).map(&:token)
  end
end
