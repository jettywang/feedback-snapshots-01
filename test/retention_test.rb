require_relative "test_helper"

class RetentionTest < Minitest::Test
  # An in-memory appender that gives each test its own name and can run a block before writing an
  # entry, so a test can move a fake clock on either side of a retention window.
  class RetainingAppender < SemanticLogger::Test::CaptureLogEvents
    attr_accessor :on_log

    # One counter for every kind of appender in this file, so a subclass cannot reuse a number and
    # give two different appenders one name.
    APPENDER_NUMBER = Concurrent::AtomicFixnum.new

    def initialize(**)
      super
      # Appenders are global across a test run, so give each its own name; a receipt records the
      # name, which keeps one test's appender apart from another's.
      self.name = "#{self.class.name}##{APPENDER_NUMBER.increment}"
    end

    # The entries this appender received from the test, not the reporter's own entries (which have
    # another logger name) or the blocker another test gated.
    def entries = events.select { |log| log.name == "RetentionDemo" && !log.message.include?("blocker") }

    def log(log)
      on_log&.call(log)
      super
    end
  end

  # Holds the worker on the entry whose message is "blocker", so a test can move the fake clock
  # while the entries behind it wait in the asynchronous appender's queue. The message is changed
  # after the gate opens, so the held write still returns and the next entry is written afterwards.
  class GatedAppender < RetainingAppender
    attr_reader :waiting, :gate

    def initialize(**)
      super
      @waiting = Queue.new
      @gate    = Queue.new
    end

    def log(log)
      if log.message == "blocker"
        waiting << true
        gate.pop
        log.message = "blocker released"
      end
      super
    end
  end

  # Fails to format an entry whose message is "boom", as a JSON serializer fails for bad content.
  class FailingAppender < SemanticLogger::Test::CaptureLogEvents
    def log(log)
      format_log(log) { |_text| raise JSON::GeneratorError, "cannot serialize #{log.message}" if log.message == "boom" }
      super
    end
  end

  describe SemanticLogger::Retention do
    let(:start) { Time.utc(2026, 1, 1, 12, 0, 0) }

    before do
      @now = start
      @policy = SemanticLogger::Retention::Policy.new(retain_for: 60, clock: -> { @now })
      SemanticLogger.retention_policy = @policy
    end

    after do
      SemanticLogger.retention_policy = nil
      SemanticLogger.flush
    end

    # Moves the fake clock forward, as time passing while an entry waits before it is written.
    def advance(seconds) = @now += seconds

    # Builds an entry as Logger#log does, with the policy's terms, for a direct QueueProcessor.
    def log_for(message, payload: nil)
      log         = SemanticLogger::Log.new("RetentionDemo", :info)
      log.message = message
      log.payload = payload
      log.retention = @policy.terms_for(log)
      log
    end

    it "writes the real value inside the window and withholds it once the window has passed" do
      appender = RetainingAppender.new
      SemanticLogger.add_appender(appender: appender, async: false)
      logger = SemanticLogger["RetentionDemo"]

      # The first entry is delivered at 12:00:00, inside its 60 second window.
      logger.info("first", payload: {tenant: "acme", secret: "inside"})
      SemanticLogger.flush

      # The second entry is logged at 12:00:00, so it is approved then, but it is not written until
      # the clock has moved on to 12:02:00, after its window, as it would after a long queue wait.
      logger.info("second", payload: {tenant: "acme", secret: "outside"})
      advance(120)
      SemanticLogger.flush

      inside, outside = appender.entries
      assert_equal({tenant: "acme", secret: "inside"}, inside.payload)
      refute inside.retained_view?

      # The second entry reached the appender at 12:02:00, after its window.
      assert_equal({retention: "[WITHHELD]"}, outside.payload)
      assert outside.retained_view?
      assert_equal [:payload], outside.withheld_fields

      # Only the restricted content is gone: the event's category and identity remain.
      assert_equal "second", outside.message
      assert_equal :info, outside.level
      assert_equal "RetentionDemo", outside.name
      refute_equal inside.event_id, outside.event_id

      # The original value is still readable by approved internal code.
      assert_equal "outside", outside.approved_value(:payload)[:secret]
    end

    it "judges an entry by when it leaves a real asynchronous queue, not when it was logged" do
      appender = GatedAppender.new
      SemanticLogger.add_appender(appender: appender, async: true, batch: false, max_queue_size: 100)
      logger = SemanticLogger["RetentionDemo"]

      # The first entry is written at 12:00:00, inside its window, so it still has its value.
      logger.info("first", payload: {tenant: "acme", secret: "inside"})
      SemanticLogger.flush
      @now = start

      # The worker holds on "blocker" while "second" waits behind it on the appender's own queue.
      logger.info("blocker")
      assert appender.waiting.pop(timeout: 5), "the blocker should reach the appender"
      logger.info("second", payload: {tenant: "acme", secret: "outside"})
      advance(120)
      appender.gate << true
      SemanticLogger.flush

      inside, outside = appender.entries
      assert_equal({tenant: "acme", secret: "inside"}, inside.payload)
      assert_equal({retention: "[WITHHELD]"}, outside.payload)
      assert_equal "second", outside.message
      assert_equal "outside", outside.approved_value(:payload)[:secret]

      # The entry's category and evidence survive, and its receipt names only this event.
      receipt = @policy.receipts.find { |r| r.event_id == outside.event_id && r.appender == appender.name }
      refute_nil receipt
      assert_equal [:payload], receipt.withheld
      assert_equal "RetentionDemo", receipt.name
      assert_equal :info, receipt.level
      refute_equal inside.event_id, outside.event_id
    end

    it "keeps the same policy when an entry waits across a close and is written after a reopen" do
      appender = GatedAppender.new
      # The queue processor of one appender, so a close here does not remove the file appender the
      # test helper uses for every test.
      processor = SemanticLogger::QueueProcessor.start(
        appender: appender, batch: false, max_queue_size: 100
      )

      processor.log(log_for("blocker"))
      assert appender.waiting.pop(timeout: 5)
      processor.log(log_for("second", payload: {secret: "after-close"}))
      advance(120)
      # Close waits behind the blocker, then stops the worker while "second" is still queued. The
      # entry stays queued, and a reopen writes it under the policy in force then.
      closer = Thread.new { processor.close }
      appender.gate << true
      closer.join(5)

      processor.reopen
      assert processor.flush

      written = appender.entries.find { |log| log.message == "second" }
      refute_nil written
      assert_equal({retention: "[WITHHELD]"}, written.payload)
      receipt = @policy.receipts.find do |r|
        r.event_id == written.event_id && r.appender == appender.name && r.withheld == [:payload]
      end
      refute_nil receipt
      assert_equal :written, receipt.status
    ensure
      processor&.close
      processor&.instance_variable_get(:@thread)&.kill
    end

    it "keeps the shared named tags and context intact, withholding only the restricted field" do
      appender = RetainingAppender.new
      SemanticLogger.add_appender(appender: appender, async: false)
      logger = SemanticLogger["RetentionDemo"]

      SemanticLogger.tagged(request_id: "r-1") do
        logger.info("shared", payload: {secret: "a"})
      end
      SemanticLogger.flush
      SemanticLogger.tagged(request_id: "r-1") do
        logger.info("shared", payload: {secret: "b"})
      end
      advance(120)
      SemanticLogger.flush

      inside, outside = appender.entries
      assert_equal({request_id: "r-1"}, inside.named_tags)
      # Named tags are restricted by default, so the expired entry withholds them too.
      assert_equal({retention: "[WITHHELD]"}, outside.named_tags)
      assert_equal({secret: "b"}, outside.approved_value(:payload))
      assert_equal({retention: "[WITHHELD]"}, outside.payload)
      assert_equal({secret: "a"}, inside.payload)
    end

    it "records one receipt per event and appender, never shared between equal-looking events" do
      first  = RetainingAppender.new
      second = RetainingAppender.new
      SemanticLogger.add_appender(appender: first, async: false)
      SemanticLogger.add_appender(appender: second, async: false)
      logger = SemanticLogger["RetentionDemo"]

      2.times { logger.info("same text", payload: {secret: "same"}) }
      SemanticLogger.flush
      logger.info("same text again", payload: {secret: "same"})
      advance(120)
      SemanticLogger.flush

      ids = first.entries.map(&:event_id)
      assert_equal ids.uniq, ids, "each event has its own identity"
      # Appenders are global, so select this test's receipts by its two appenders' names.
      refunds = @policy.receipts.select { |receipt| [first.name, second.name].include?(receipt.appender) }
      assert_equal ids.to_h { |id| [id, 2] }, refunds.each_with_object(Hash.new(0)) { |r, sum| sum[r.event_id] += 1 }
      # The two entries written before the clock moved kept their payload; only the third was
      # withheld. An event's receipt is only ever that event's.
      withheld = refunds.map { |receipt| [receipt.event_id, receipt.withheld] }
      assert_equal 2, withheld.count { |event_id, fields| event_id == ids.last && fields == [:payload] }
      assert_equal 4, withheld.count { |event_id, fields| event_id != ids.last && fields.empty? }
    end

    it "withholds failure evidence but keeps the event category for an expired entry" do
      appender         = FailingAppender.new
      internal         = SemanticLogger::Test::CaptureLogEvents.new
      appender.logger  = internal
      SemanticLogger.add_appender(appender: appender, async: false)
      logger = SemanticLogger["RetentionDemo"]

      logger.info("boom", payload: {secret: "boom"})
      @now += 120
      SemanticLogger.flush

      assert_equal [], appender.events.select { |event| event.name == "RetentionDemo" }
      failure = internal.events.find { |event| event.message.include?("Discarded") }
      refute_nil failure, internal.events.map(&:message).inspect
      refute_includes failure.message, "secret"
      assert_equal SemanticLogger::Retention::WithheldError, failure.exception.class
      assert_includes failure.exception.message, "JSON::GeneratorError"
      refute_includes failure.exception.message, "secret"
    end

    it "follows the same policy when a close discards entries the destination could not take" do
      appender = RetainingAppender.new
      # Cannot reach its destination for the queued entry, so the flush and close discard it.
      appender.on_log = ->(log) { raise IOError, "destination unavailable" if log.message == "held" }
      SemanticLogger.add_appender(appender: appender, async: true, batch: false, max_queue_size: 100,
                                  async_max_retries: 1)
      logger = SemanticLogger["RetentionDemo"]

      logger.info("held", payload: {secret: "held"})
      advance(120)
      Thread.new { SemanticLogger.close }.join(5)

      discarded = @policy.receipts.find { |receipt| receipt.status == :discarded }
      refute_nil discarded, @policy.receipts.map(&:to_h).inspect
      assert_equal [:payload], discarded.withheld
      assert_equal "IOError", discarded.error
    end
  end
end
