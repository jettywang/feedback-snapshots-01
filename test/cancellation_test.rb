# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__)) unless $LOAD_PATH.include?(File.expand_path("../lib", __dir__))

require "faktory"
require "faktory/cancellation"

class CancellationParserTest < Minitest::Test
  FIXTURES = File.expand_path("fixtures", __dir__)

  def read_fixture(name)
    File.read(File.join(FIXTURES, name))
  end

  def test_parse_set_entry_from_single_quoted_retries_markup
    entry = Faktory::JobInspector.parse_set_entry(read_fixture("retries.html"), "jid-retry-0001")
    assert_equal "2026-12-11T20:13:22.587841749Z|jid-retry-0001", entry[:key]
    assert_equal "2026-12-11T20:13:22.587841749Z", entry[:score]
    assert_equal "summaries", entry[:queue]
    assert_equal "SummaryAggregateJob", entry[:jobtype]
    assert_equal 0, entry[:retry_count]
    assert_equal({ "summary_no" => "BIZ-0001" }, entry[:args])
  end

  def test_parse_set_entry_from_double_quoted_scheduled_markup
    entry = Faktory::JobInspector.parse_set_entry(read_fixture("scheduled.html"), "jid-sched-0001")
    assert_equal "jid-sched-0001", entry[:key].split("|", 2).last
    assert_equal "summaries", entry[:queue]
    assert_equal "SummaryAggregateJob", entry[:jobtype]
    assert_equal({ "summary_no" => "BIZ-SCHED" }, entry[:args])
  end

  def test_parse_set_entry_returns_nil_for_unknown_jid
    assert_nil Faktory::JobInspector.parse_set_entry(read_fixture("retries.html"), "does-not-exist")
  end

  def test_parse_custom_extracts_business_identity
    custom = Faktory::JobInspector.parse_custom(read_fixture("detail.html"))
    assert_equal({ "business_key" => "BIZ-0001", "migration" => "old" }, custom)
  end

  def test_busy_detection_matches_code_cell
    html = read_fixture("busy.html")
    assert Faktory::JobInspector.busy_contains?(html, "jid-busy-0001")
    refute Faktory::JobInspector.busy_contains?(html, "jid-other")
  end

  def test_queue_page_detection
    html = read_fixture("queue.html")
    assert Faktory::JobInspector.queue_contains?(html, "jid-queue-0001")
    refute Faktory::JobInspector.queue_contains?(html, "jid-queue-missing")
  end

  def test_queue_pages_extraction
    html = '<a href="/queues">all</a><a href="/queues/summaries">s</a><a href="/queues/billing">b</a>'
    assert_equal %w[summaries billing], Faktory::JobInspector.queue_pages(html)
  end
end

class CancellationOrchestrationTest < Minitest::Test
  JID = "jid-cancel-0001"

  class FakeInspector
    def initialize(states)
      @states = states
      @queries = []
    end

    attr_reader :queries

    def state_for(_jid)
      @queries << _jid
      @states.shift || Faktory::JobState.new(location: :none, jid: _jid)
    end
  end

  def state(location, jid = JID, **attrs)
    Faktory::JobState.new(location: location, jid: jid, **attrs)
  end

  def build_client
    client = Faktory::Client.allocate
    client.instance_variable_set(:@location, URI("tcp://old-broker.example:7419"))
    client.instance_variable_set(:@sock, nil)
    client.define_singleton_method(:transaction) do |&block|
      block.call
    end
    mutations = []
    client.define_singleton_method(:mutate) do |cmd, target, filter|
      mutations << { cmd: cmd, target: target, filter: filter.hash.dup }
      true
    end
    [client, mutations]
  end

  def test_cancel_pending_retry_uses_exact_jid_and_returns_canceled
    client, mutations = build_client
    inspector = FakeInspector.new([
      state(:retries, jobtype: "SummaryAggregateJob", queue: "summaries", business_key: "BIZ-1"),
      state(:none)
    ])

    result = client.cancel_job(JID, inspector: inspector, business_key: "BIZ-1")

    assert result.success?
    assert_equal :canceled, result.status
    assert_equal "old-broker.example:7419", result.broker
    assert_equal :retries, result.location_before
    assert_equal :none, result.location_after
    assert_operator result.elapsed_ms, :>=, 0
    assert_equal 1, mutations.size
    mutation = mutations.first
    assert_equal "discard", mutation[:cmd]
    assert_equal "retries", mutation[:target]
    assert_equal [JID], mutation[:filter][:jids]
    assert_equal "SummaryAggregateJob", mutation[:filter][:jobtype]
  end

  def test_kill_action_targets_retries_and_reports_killed
    client, mutations = build_client
    inspector = FakeInspector.new([state(:retries), state(:dead)])

    result = client.cancel_job(JID, action: :kill, inspector: inspector)

    assert_equal :killed, result.status
    assert result.killed?
    assert_equal "kill", mutations.first[:cmd]
    assert_equal "retries", mutations.first[:target]
    assert_equal [JID], mutations.first[:filter][:jids]
  end

  def test_business_key_mismatch_aborts_before_mutation
    client, mutations = build_client
    inspector = FakeInspector.new([state(:retries, business_key: "WRONG-BIZ")])

    result = client.cancel_job(JID, inspector: inspector, business_key: "BIZ-EXPECTED")

    assert_equal :identity_mismatch, result.status
    refute result.success?
    assert_equal [], mutations
    assert_includes result.message, "BIZ-EXPECTED"
  end

  def test_business_matcher_callable_can_approve_or_deny
    client, mutations = build_client
    denied = FakeInspector.new([state(:retries, args: [{ "summary_no" => "BIZ" }])])
    result = client.cancel_job(JID, inspector: denied, business_match: ->(_state) { false })
    assert_equal :identity_mismatch, result.status
    assert_equal [], mutations

    client2, mutations2 = build_client
    approved = FakeInspector.new([state(:retries), state(:none)])
    result2 = client2.cancel_job(JID, inspector: approved, business_match: ->(_state) { true })
    assert_equal :canceled, result2.status
    assert_equal 1, mutations2.size
  end

  def test_already_running_job_gets_clear_running_result
    client, mutations = build_client
    inspector = FakeInspector.new([state(:busy)])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :running, result.status
    assert result.already_started?
    assert_equal [], mutations
    assert_includes result.message, "already executing"
  end

  def test_queued_job_is_reported_not_mutated
    client, mutations = build_client
    inspector = FakeInspector.new([state(:queue, queue: "default")])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :queued, result.status
    assert_equal [], mutations
  end

  def test_missing_jid_reports_not_found
    client, mutations = build_client
    inspector = FakeInspector.new([state(:none)])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :not_found, result.status
    assert result.not_found?
    assert_equal [], mutations
  end

  def test_dead_job_is_reported
    client, mutations = build_client
    inspector = FakeInspector.new([state(:dead)])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :dead, result.status
    assert_equal [], mutations
  end

  def test_race_with_retry_release_into_busy_reports_running_after_mutation
    client, mutations = build_client
    inspector = FakeInspector.new([state(:retries), state(:busy)])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :running, result.status
    assert_equal :retries, result.location_before
    assert_equal :busy, result.location_after
    assert_equal 1, mutations.size
  end

  def test_unknown_state_still_uses_exact_jid_and_verifies_after
    client, mutations = build_client
    inspector = FakeInspector.new([
      state(:unknown, message: "Net::HTTPError"),
      state(:none)
    ])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :canceled, result.status
    assert_equal :unknown, result.location_before
    assert_equal "retries", mutations.first[:target]
    assert_equal [JID], mutations.first[:filter][:jids]
  end

  def test_mutation_that_does_not_remove_entry_is_failed
    client, mutations = build_client
    inspector = FakeInspector.new([state(:retries), state(:retries)])

    result = client.cancel_job(JID, inspector: inspector)

    assert_equal :failed, result.status
    assert_equal 1, mutations.size
  end

  def test_validates_arguments
    client, _mutations = build_client
    inspector = FakeInspector.new([])
    assert_raises(ArgumentError) { client.cancel_job("", inspector: inspector) }
    assert_raises(ArgumentError) { client.cancel_job(JID, action: :explode, inspector: inspector) }
    assert_raises(ArgumentError) { client.cancel_job(JID, target: :queue, inspector: inspector) }
  end

  def test_result_serializes_to_json
    result = Faktory::CancellationResult.new(status: :canceled, jid: JID, broker: "old:7419", elapsed_ms: 4.2)
    parsed = JSON.parse(result.to_json)
    assert_equal "canceled", parsed["status"]
    assert_equal JID, parsed["jid"]
    assert_equal "old:7419", parsed["broker"]
  end

  def test_client_exposes_disposition_api
    client = Faktory::Client.allocate
    assert_respond_to client, :cancel_job
    assert_respond_to client, :job_state
    assert_respond_to client, :cancel_status
  end
end
