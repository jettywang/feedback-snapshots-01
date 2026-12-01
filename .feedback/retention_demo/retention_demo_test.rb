# frozen_string_literal: true

$LOAD_PATH.unshift(__dir__)
require "minitest/autorun"
require "date"
require "time"
require_relative "version_store"
require_relative "versioned_record"
require_relative "holds"
require_relative "cleaner"
require_relative "compliance"

class RetentionDemoTest < Minitest::Test
  def setup
    Contract.instance_variable_set(:@id_sequence, 0)
    Contract.instance_variable_set(:@instances, {})
    @store = VersionStore.new
    Contract.instance_variable_set(:@version_store, @store)
    @registry = HoldRegistry.new
    @audit = AuditLog.new
    @gateway = ComplianceGateway.new(available: true)
    @policy = RetentionPolicy.new(keep_last: 3)
    @cleaner = VersionCleaner.new(
      store: @store, registry: @registry, audit_log: @audit,
      policy: @policy, gateway: @gateway
    )
    @record = Contract.create!(
      title: "Deal", status: "draft", amount: 0, owner: "ops",
      whodunnit: "alice", at: Time.utc(2026, 1, 1, 9)
    )
    (2..6).each do |day|
      @record.update!(amount: day * 100, whodunnit: "alice",
                      at: Time.utc(2026, 1, day, 9))
    end
  end

  def test_versions_record_full_snapshot_and_changes
    versions = @store.for_item(@record)
    assert_equal 6, versions.length
    assert_equal "create", versions.first.event
    assert_equal({ "amount" => [500, 600] }, versions.last.object_changes)
    assert_equal 600, versions.last.object[:amount]
  end

  def test_reify_rebuilds_any_historical_snapshot
    third = @store.for_item(@record)[2]
    assert_equal({ id: @record.id, title: "Deal", status: "draft",
                   amount: 300, owner: "ops", signed_at: nil },
                 third.reify)
  end

  def test_invalid_hold_is_rejected_and_never_protects
    bad = RetentionHold.build_unsafe(
      id: "BAD", item_type: @record.class.name, item_id: @record.id,
      window_start: Date.new(2026, 2, 1), window_end: Date.new(2026, 1, 1),
      reason: "x", approver: "y"
    )
    assert_nil @registry.submit(bad)
    assert_equal 1, @registry.rejected.size
    assert_empty @registry.valid_holds_for(@store.for_item(@record).first)
  end

  def test_hold_is_scoped_to_record_and_window
    other = Contract.create!(
      title: "Other", status: "draft", amount: 0, owner: "ops",
      whodunnit: "bob", at: Time.utc(2026, 1, 1, 10)
    )
    hold = RetentionHold.new(
      id: "H1", item: @record,
      window_start: Date.new(2026, 1, 1), window_end: Date.new(2026, 1, 3),
      reason: "audit", approver: "lead"
    )
    @registry.submit(hold)
    mine = @store.for_item(@record)
    theirs = @store.for_item(other)
    assert_equal [mine[0].id, mine[1].id, mine[2].id],
                 mine.select { |version| hold.covers?(version) }.map(&:id)
    refute hold.covers?(theirs.first)
  end

  def test_gateway_outage_parks_eligible_versions_but_deletes_nothing
    @gateway.available = false
    @cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    assert_equal 6, @store.for_item(@record).length
    assert_empty @store.deleted
    decisions = @audit.all.map(&:decision)
    assert_includes decisions, RetentionDecisions::PENDING_REVIEW
    refute_includes decisions, RetentionDecisions::DELETED
  end

  def test_recovery_deletes_only_versions_outside_hold_and_tail
    hold = RetentionHold.new(
      id: "H1", item: @record,
      window_start: Date.new(2026, 1, 1), window_end: Date.new(2026, 1, 2),
      reason: "audit", approver: "lead"
    )
    @registry.submit(hold)
    @gateway.available = false
    @cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    @gateway.available = true
    @cleaner.run!(@record, now: Time.utc(2026, 2, 2))

    surviving = @store.for_item(@record).map(&:id)
    assert_equal [1, 2, 4, 5, 6], surviving
    assert_equal [3], @store.deleted.map(&:id)
    reasons = @audit.all.group_by(&:version_id).transform_values { |entries|
      entries.map(&:decision)
    }
    assert_equal [RetentionDecisions::HELD, RetentionDecisions::HELD], reasons[1]
    assert_equal [RetentionDecisions::PENDING_REVIEW, RetentionDecisions::DELETED],
                 reasons[3]
  end

  def test_unconfigured_policy_parks_instead_of_deleting
    cleaner = VersionCleaner.new(
      store: @store, registry: @registry, audit_log: @audit,
      policy: RetentionPolicy.unconfigured, gateway: @gateway
    )
    cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    assert_empty @store.deleted
    assert_includes @audit.all.map(&:decision), RetentionDecisions::PENDING_REVIEW
    entry = @audit.all.find { |candidate|
      candidate.decision == RetentionDecisions::PENDING_REVIEW
    }
    assert_match(/unconfigured/, entry.detail)
  end

  def test_create_version_is_always_kept_as_baseline
    @cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    assert_equal 1, @store.for_item(@record).first.id
    assert_equal RetentionDecisions::BASELINE,
                 @audit.for_version(1).last.decision
  end

  def test_destruction_is_per_version_never_item_wide
    @cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    @cleaner.run!(@record, now: Time.utc(2026, 2, 2))
    @store.deleted.each do |version|
      assert_equal @record.id, version.item_id
    end
    assert @store.for_item(@record).length >= 4
    assert_equal 2, @store.deleted.length
  end

  def test_audit_log_explains_every_decision_to_compliance
    hold = RetentionHold.new(
      id: "H1", item: @record,
      window_start: Date.new(2026, 1, 1), window_end: Date.new(2026, 1, 6),
      reason: "audit", approver: "lead"
    )
    @registry.submit(hold)
    @cleaner.run!(@record, now: Time.utc(2026, 2, 1))
    query = ComplianceQuery.new(store: @store, registry: @registry, audit_log: @audit)
    row = query.why_kept(@record).first
    assert_equal "H1", row[:hold_id]
    assert_equal "lead", row[:approver]
    assert_equal RetentionDecisions::HELD, row[:reason_code]
  end
end
