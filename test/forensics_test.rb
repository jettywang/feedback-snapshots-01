require_relative "test_helper"

# In-memory appender whose #log enters a gate and blocks until the test releases it, but only for
# entries whose text contains `marker`; ambient harness logs (the Minitest reporter's START/PASS
# entries, for example) pass through immediately and never touch the gate. It signals that the real
# write boundary has been reached for the marker event, and records the entry only after the gate
# opens, so a test can observe the "started but not yet saved" window for its own event.
class ForensicsBlockerAppender < SemanticLogger::Subscriber
  attr_reader :received

  def initialize(marker:)
    super()
    @marker         = marker
    @received       = Concurrent::Array.new
    @entered        = Concurrent::Event.new
    @release_gate   = Concurrent::Event.new
    @saved          = Concurrent::Event.new
    @entered_count  = 0
    @count_mutex    = Mutex.new
  end

  def log(log)
    return unless log.message.to_s.include?(@marker)

    @count_mutex.synchronize { @entered_count += 1 }
    @entered.set
    @release_gate.wait(10)
    @received << log
    @saved.set
  end

  def wait_entered(timeout = 5) = @entered.wait(timeout)

  def wait_saved(timeout = 5) = @saved.wait(timeout)

  def release! = @release_gate.set

  def entered_count = @count_mutex.synchronize { @entered_count }
end

# Always-succeeding in-memory appender that keeps the Log objects it is given. With `only:` (a
# String or Regexp) it records just the entries the test cares about, so ambient harness logs do
# not inflate its counts.
class ForensicsOkAppender < SemanticLogger::Subscriber
  attr_reader :received

  def initialize(only: nil)
    super()
    @only     = only
    @received = Concurrent::Array.new
  end

  def log(log)
    return if @only && !matches?(log.message.to_s)

    @received << log
  end

  private

  def matches?(text)
    @only.is_a?(Regexp) ? @only.match?(text) : text.include?(@only.to_s)
  end
end

# In-memory appender whose first write of the configured message fails with a fake destination
# error that wrote nothing. The QueueProcessor holds the entry and resends it after the back-off;
# the second attempt succeeds, exercising the failure -> retry -> recovery evidence path.
class ForensicsFlakyAppender < SemanticLogger::Subscriber
  class FakeDestinationFailure < StandardError; end

  attr_reader :received, :attempts

  def initialize(failing_message: "安全告警-相同文案的两个事件")
    super()
    @received        = Concurrent::Array.new
    @attempts        = Concurrent::Array.new
    @mutex           = Mutex.new
    @attempt_count   = 0
    @failures_left   = 1
    @failing_message = failing_message
  end

  def log(log)
    attempt_number = @mutex.synchronize { @attempt_count += 1 }
    monotonic     = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @attempts << {id: log.forensic_id, attempt: attempt_number, at: monotonic}

    should_fail =
      @mutex.synchronize do
        if @failures_left.positive? && log.message.to_s.include?(@failing_message)
          @failures_left -= 1
          true
        else
          false
        end
      end

    raise FakeDestinationFailure, "simulated destination outage for event #{log.forensic_id}" if should_fail

    @received << log
  end

  # The failed write stored none of the entry, so the pipeline may write it again.
  def wrote_nothing?(_exception) = true

  # Not a content error: the destination is at fault and the pipeline backs off and retries.
  def message_error?(_exception) = false
end

class ForensicsAcceptanceTest < Minitest::Test
  BLOCK_MESSAGE = "取证-阻塞探针事件"
  PRE_MESSAGE   = "安全告警-发送异常前已独立处理的事件"
  DUP_MESSAGE   = "安全告警-相同文案的两个事件"

  def setup
    SemanticLogger.default_level = :trace
    SemanticLogger::Forensics.reset!
    SemanticLogger::Forensics.enable!

    @added   = []
    @blocker = nil
    @logger  = SemanticLogger["ForensicsAcceptanceTest"]
  end

  def teardown
    @blocker&.release!
    @added.each { |appender| SemanticLogger.remove_appender(appender) rescue nil }
    SemanticLogger::Forensics.disable!
    SemanticLogger.flush rescue nil
  end

  # The blocking in-memory appender: verify the real start time, the not-yet-saved window, and the
  # later confirmation after the gate is released, with enqueue ordering before start.
  def test_blocking_appender_records_real_start_unsaved_window_and_recovery
    @blocker     = ForensicsBlockerAppender.new(marker: BLOCK_MESSAGE)
    ok_appender  = ForensicsOkAppender.new(only: BLOCK_MESSAGE)
    blocker_proxy = SemanticLogger.add_appender(appender: @blocker, async: true)
    ok_proxy      = SemanticLogger.add_appender(appender: ok_appender)
    @added.concat([blocker_proxy, ok_proxy])

    @logger.info(BLOCK_MESSAGE)

    assert @blocker.wait_entered(5), "blocking appender never entered its #log boundary"

    trace   = wait_for_trace(BLOCK_MESSAGE)
    receipt = SemanticLogger::Forensics.receipt(trace.id, @blocker)

    # The write has genuinely started on the appender worker, but has not been acknowledged.
    assert_equal :in_progress, receipt.status
    assert_equal 1, receipt.attempt_count
    assert_nil receipt.confirmed_at
    assert_nil receipt.confirmed_monotonic
    assert_equal :open, receipt.attempts.first.outcome
    assert_equal 0, @blocker.received.size, "entry must not be saved while the appender is blocked"

    # Enqueue (main pipeline hand-off) happens before the actual destination write starts.
    assert_kind_of Float, trace.enqueued_monotonic
    assert trace.enqueued_monotonic <= receipt.started_monotonic

    # No confirmation evidence exists yet for this event at the blocked appender.
    assert_empty(
      SemanticLogger::Forensics.timeline(event_id: trace.id, kind: :attempt_confirmed, appender: @blocker)
    )

    # Release the block: the write completes and the receipt is confirmed at the recovered point.
    @blocker.release!
    assert @blocker.wait_saved(5), "blocking appender did not save the entry after release"
    assert(
      SemanticLogger::Forensics.wait_for(timeout: 5) do
        SemanticLogger::Forensics.receipt(trace.id, @blocker)&.confirmed?
      end,
      "blocker receipt was not confirmed after release"
    )
    SemanticLogger.flush

    receipt = SemanticLogger::Forensics.receipt(trace.id, @blocker)
    assert_equal :confirmed, receipt.status
    assert_equal 1, receipt.attempt_count
    assert_equal :confirmed, receipt.attempts.first.outcome
    refute_nil receipt.confirmed_at
    assert receipt.confirmed_monotonic >= receipt.started_monotonic
    assert_equal [trace.id], @blocker.received.map(&:forensic_id)

    # The boundary timeline for the event follows the real pipeline order.
    kinds = SemanticLogger::Forensics.timeline(event_id: trace.id).map(&:kind)
    assert kinds.index(:generated) < kinds.index(:enqueued)
    assert kinds.index(:enqueued) < kinds.index(:routed)
    assert kinds.index(:routed) < kinds.rindex(:attempt_started)
    assert kinds.rindex(:attempt_started) < kinds.rindex(:attempt_confirmed)

    # The other (inline) appender has its own independent confirmation of the same event.
    ok_receipt = SemanticLogger::Forensics.receipt(trace.id, ok_appender)
    assert ok_receipt&.confirmed?
    assert_equal [trace.id], ok_appender.received.map(&:forensic_id)

    # The report is a usable forensic artefact naming the actual destination and event.
    report = SemanticLogger::Forensics.report
    assert_includes report, "ForensicsBlockerAppender"
    assert_includes report, trace.id.to_s
  end

  # A fake destination failure followed by recovery: the failed attempt and the retry success are
  # separate attempts on one receipt bound to one event. Two events with identical text get
  # distinct ids and never share a receipt; content processed before the failure keeps independent
  # evidence.
  def test_fake_failure_recovery_keeps_identical_events_and_receipts_independent
    ok_appender    = ForensicsOkAppender.new(only: /\A安全告警-/)
    flaky_appender = ForensicsFlakyAppender.new
    ok_proxy       = SemanticLogger.add_appender(appender: ok_appender)
    flaky_proxy    = SemanticLogger.add_appender(appender: flaky_appender, async: true)
    @added.concat([ok_proxy, flaky_proxy])

    # Remove the real 1s back-off wait; the retry mechanism itself is unchanged.
    backoff = flaky_proxy.processor.instance_variable_get(:@backoff)
    backoff.stub(:wait, -> {}) do
      # An earlier event is fully processed at the flaky destination before the failure scenario.
      @logger.info(PRE_MESSAGE)
      pre_trace = wait_for_trace(PRE_MESSAGE)
      assert(
        SemanticLogger::Forensics.wait_for(timeout: 5) do
          SemanticLogger::Forensics.receipt(pre_trace.id, flaky_appender)&.confirmed?
        end,
        "pre-failure event was not confirmed at the flaky appender"
      )
      pre_flaky_receipt = SemanticLogger::Forensics.receipt(pre_trace.id, flaky_appender)
      pre_ok_receipt    = SemanticLogger::Forensics.receipt(pre_trace.id, ok_appender)
      assert pre_flaky_receipt.confirmed?
      assert pre_ok_receipt&.confirmed?

      # Two events with exactly the same visible text.
      @logger.info(DUP_MESSAGE)
      @logger.info(DUP_MESSAGE)

      assert(
        SemanticLogger::Forensics.wait_for(timeout: 10) do
          duplicates = SemanticLogger::Forensics.by_message(DUP_MESSAGE)
          duplicates.size == 2 &&
            duplicates.all? { |trace| SemanticLogger::Forensics.receipt(trace.id, flaky_appender)&.confirmed? }
        end,
        "the two identical events were not both confirmed at the flaky appender"
      )

      duplicates = SemanticLogger::Forensics.by_message(DUP_MESSAGE)
      assert_equal 2, duplicates.size
      event_ids = duplicates.map(&:id)
      assert_equal 2, event_ids.uniq.size, "identical text must not share one event identity"

      recovered_receipt = nil
      duplicates.each do |trace|
        flaky_receipt = SemanticLogger::Forensics.receipt(trace.id, flaky_appender)
        ok_receipt     = SemanticLogger::Forensics.receipt(trace.id, ok_appender)

        assert flaky_receipt.confirmed?,
               "flaky receipt for event #{trace.id} ended as #{flaky_receipt.status}"
        assert ok_receipt&.confirmed?, "ok receipt for event #{trace.id} is missing/unconfirmed"
        assert_equal trace.id, flaky_receipt.event_id
        assert_equal trace.id, ok_receipt.event_id

        if flaky_receipt.attempt_count >= 2
          recovered_receipt = flaky_receipt
          attempts = flaky_receipt.attempts
          assert_equal 2, attempts.size
          assert_equal :failed, attempts[0].outcome
          assert_equal "ForensicsFlakyAppender::FakeDestinationFailure", attempts[0].error_class
          assert_equal :confirmed, attempts[1].outcome
          assert_nil attempts[1].error_class
          assert flaky_receipt.failed_monotonic < flaky_receipt.confirmed_monotonic
          assert_operator flaky_receipt.confirmed_at, :>, flaky_receipt.failed_at
        else
          assert_equal 1, flaky_receipt.attempt_count
          assert_equal :confirmed, flaky_receipt.attempts.first.outcome
        end
      end

      assert recovered_receipt, "the first identical event should fail once then recover on retry"

      # Independent evidence for the content already processed before the send exception: the
      # pre-failure event's flaky confirmation is sequenced before the failed attempt.
      pre_confirm_seq =
        SemanticLogger::Forensics.timeline(event_id: pre_trace.id, kind: :attempt_confirmed,
                                           appender: flaky_appender).map(&:seq).max
      first_failure_seq =
        SemanticLogger::Forensics.timeline(kind: :attempt_failed, appender: flaky_appender).map(&:seq).min
      assert pre_confirm_seq < first_failure_seq,
             "pre-failure processed content must have independent evidence before the exception"

      # Both identical events were actually stored as distinct Log objects at both destinations.
      flaky_dups = flaky_appender.received.select { |log| log.message == DUP_MESSAGE }
      ok_dups    = ok_appender.received.select { |log| log.message == DUP_MESSAGE }
      assert_equal 2, flaky_dups.size
      assert_equal 2, ok_dups.size
      assert_equal event_ids.sort, flaky_dups.map(&:forensic_id).sort
      assert_equal event_ids.sort, ok_dups.map(&:forensic_id).sort
      # Marker events only: PRE (1 call) + first DUP (failed + resend = 2) + second DUP (1).
      marker_calls = flaky_appender.attempts.count { |attempt| [pre_trace.id, *event_ids].include?(attempt[:id]) }
      assert_equal 4, marker_calls, "pre event + failed dup attempt + recovered dup + second dup"

      SemanticLogger.flush
    end
  end

  # Recording is strictly optional: with it disabled the ledger stays empty while logging and
  # delivery work exactly as before, and every Log still carries its own identity.
  def test_forensic_recording_is_opt_in_and_does_not_change_delivery
    SemanticLogger::Forensics.disable!
    SemanticLogger::Forensics.reset!

    appender = ForensicsOkAppender.new(only: "forensics-disabled-event")
    proxy    = SemanticLogger.add_appender(appender: appender)
    @added << proxy

    @logger.info("forensics-disabled-event")
    SemanticLogger.flush

    assert_empty SemanticLogger::Forensics.records
    assert_equal 1, appender.received.size
    stored = appender.received.first
    assert_equal "forensics-disabled-event", stored.message
    refute_nil stored.forensic_id
    assert_equal stored.forensic_id, stored.event_id
  end

  private

  def wait_for_trace(message, timeout: 5)
    trace = nil
    found =
      SemanticLogger::Forensics.wait_for(timeout: timeout) do
        trace = SemanticLogger::Forensics.by_message(message).first
        !trace.nil?
      end
    assert found, "timed out waiting for forensic trace of #{message.inspect}"
    trace
  end
end
