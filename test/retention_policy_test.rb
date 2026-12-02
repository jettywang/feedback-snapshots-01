require_relative "test_helper"

class RetentionPolicyTest < Minitest::Test
  describe SemanticLogger::Retention::Policy do
    let(:now) { Time.utc(2026, 1, 1, 12, 0, 0) }
    let(:policy) { SemanticLogger::Retention::Policy.new(retain_for: 60, clock: -> { @now ||= now }) }

    def log_for(message = "hello", payload: {secret: "s"})
      log         = SemanticLogger::Log.new("RetentionPolicyTest", :info)
      log.message = message
      log.payload = payload
      log
    end

    it "rejects a retention window that is not a non-negative number" do
      assert_raises(ArgumentError) { SemanticLogger::Retention::Policy.new(retain_for: -1) }
      assert_raises(ArgumentError) { SemanticLogger::Retention::Policy.new(retain_for: "60") }
    end

    it "rejects a restricted field an entry does not have" do
      error = assert_raises(ArgumentError) { SemanticLogger::Retention::Policy.new(retain_for: 60, fields: [:password]) }

      assert_includes error.message, "Expected retention fields"
    end

    it "rejects a clock that cannot return a time" do
      assert_raises(ArgumentError) { SemanticLogger::Retention::Policy.new(retain_for: 60, clock: now) }
    end

    it "starts a window when the entry was approved, by default when it was logged" do
      @now = now
      terms = policy.terms_for(log_for)

      assert_equal now, terms.approved_at
      assert_equal now + 60, terms.expires_at
      refute terms.expired?
      assert terms.expired?(now + 60)
    end

    it "takes an approval time from a callable, so a window can begin earlier or later" do
      policy = SemanticLogger::Retention::Policy.new(retain_for: 60, clock: -> { now }, approved_at: ->(_log) { now - 30 })

      assert_equal now + 30, policy.terms_for(log_for).expires_at
    end

    it "withholds only the fields the policy names" do
      policy = SemanticLogger::Retention::Policy.new(retain_for: 60, clock: -> { @now ||= now }, fields: [:payload])
      log    = log_for(payload: {secret: "s"})
      log.retention = policy.terms_for(log)
      @now          = now + 120

      view = log.retained_view

      assert_equal({retention: "[WITHHELD]"}, view.payload)
      assert_equal "hello", view.message
      assert_equal "hello", view.approved_value(:message)
      assert_equal({secret: "s"}, view.approved_value(:payload))
      assert_equal({secret: "s"}, log.payload)
    end

    it "keeps at most max_receipts, dropping the oldest" do
      policy = SemanticLogger::Retention::Policy.new(retain_for: 60, clock: -> { now }, max_receipts: 1)
      log    = log_for
      log.retention = policy.terms_for(log)
      SemanticLogger::Retention.record(log, SemanticLogger::Test::CaptureLogEvents.new)
      SemanticLogger::Retention.record(log, SemanticLogger::Test::CaptureLogEvents.new)

      assert_equal 1, policy.receipts.size
    end

    it "returns the receipts of one event by id" do
      log = log_for
      log.retention = policy.terms_for(log)
      SemanticLogger::Retention.record(log, SemanticLogger::Test::CaptureLogEvents.new)

      assert_equal 1, policy.receipts_for(log.event_id).size
      assert_empty policy.receipts_for(log.event_id + 1)
    end

    it "keeps the event id of an entry copied to another Ractor" do
      log = log_for
      id  = log.event_id
      copy = log.dup
      copy.event_id_source = id

      assert_equal id, copy.event_id
    end
  end
end
