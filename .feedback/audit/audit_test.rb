# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "archive"
require_relative "fixture"
require_relative "report"

class OfflineAuditArchiveTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
    @path = File.join(@dir, "versions.csv")
    @archive = PaperTrailAudit::Fixture.build!(@path)
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def test_archive_roundtrips_through_csv_and_keeps_checksum
    reloaded = PaperTrailAudit::Archive.load!(@path)
    assert_equal @archive.rows.map(&:id), reloaded.rows.map(&:id)
    assert_equal @archive.checksum, reloaded.checksum
    assert_match(/\A[0-9a-f]{64}\z/, @archive.checksum)
  end

  def test_per_entity_timeline_uses_created_at_then_integer_id
    ids = @archive.timeline("Document", "42").map(&:id)
    assert_equal %w[101 102 103 105 106 107 108 X-204], ids
  end

  def test_same_second_local_sequences_are_ordered_by_integer_id
    history = @archive.timeline("Document", "42")
    first = history.find { |row| row.id == "107" }
    second = history.find { |row| row.id == "108" }
    assert_equal first.created_at, second.created_at
    evidence = @archive.transition_evidence(first, second)
    assert_equal :tie_by_id, evidence[:status]
    assert_includes evidence[:basis], "id 108 在 id 107 之后"
    assert_includes evidence[:uncertainty], "同秒"
  end

  def test_distinct_timestamps_are_ordered_on_time_alone
    history = @archive.timeline("Document", "42")
    evidence = @archive.transition_evidence(history[0], history[1])
    assert_equal :ordered, evidence[:status]
    assert_nil evidence[:uncertainty]
  end

  def test_same_timestamp_inside_one_local_sequence_is_tie_resolved_by_id
    history = @archive.timeline("Document", "42")
    local_tie = history.find { |row| row.id == "108" }
    imported = history.find { |row| row.id == "X-204" }
    assert_equal local_tie.created_at, imported.created_at
    evidence = @archive.transition_evidence(local_tie, imported)
    assert_equal :undetermined, evidence[:status]
    assert_includes evidence[:basis], "不同 id 来源"
  end

  def test_same_timestamp_same_source_resolves_by_integer_id
    crafted = [
      PaperTrailAudit::VersionRow.new(id: "5", item_type: "Doc", item_id: "1",
                                      event: "update", whodunnit: "alice", created_at: "2026-11-30T09:06:00Z"),
      PaperTrailAudit::VersionRow.new(id: "6", item_type: "Doc", item_id: "1",
                                      event: "update", whodunnit: "bob", created_at: "2026-11-30T09:06:00Z")
    ]
    archive = PaperTrailAudit::Archive.new(":memory:", crafted)
    evidence = archive.transition_evidence(crafted[0], crafted[1])
    assert_equal :tie_by_id, evidence[:status]
    assert_includes evidence[:basis], "id 6 在 id 5 之后"
    assert_includes evidence[:uncertainty], "同秒"
  end

  def test_chain_gap_is_reported_not_silently_bridged
    gaps = @archive.chain_gaps("Document", "42")
    assert_equal 1, gaps.size
    assert_equal "103", gaps.first[:after].id
    assert_equal "105", gaps.first[:before].id
    assert_equal 1, gaps.first[:missing]
  end

  def test_rollback_rows_are_flagged_and_verified_against_source
    rollbacks = @archive.rollback_rows
    assert_equal 1, rollbacks.size
    rollback = rollbacks.first
    assert_equal "106", rollback.id
    assert_equal PaperTrailAudit::ROLLBACK, rollback.cause
    result = @archive.verify_rollback(rollback)
    assert_equal :verified, result[:status]
    assert_equal "102", result[:target].id
  end

  def test_rollback_mismatch_is_surfaced
    bad = PaperTrailAudit::VersionRow.new(
      id: "300", item_type: "Document", item_id: "42", event: "update",
      whodunnit: "bob", created_at: "2026-11-30T10:00:00Z",
      cause: PaperTrailAudit::ROLLBACK, reified_from: "102",
      object: JSON.generate(title: "被污染的内容")
    )
    archive = PaperTrailAudit::Archive.new(":memory:", @archive.rows + [bad])
    result = archive.verify_rollback(bad)
    assert_equal :mismatch, result[:status]
  end

  def test_cross_item_same_second_rows_never_share_a_history
    ties = @archive.timestamp_ties
    cross = ties.find { |tie| tie[:cross_item] }
    refute_nil cross
    item_42 = @archive.timeline("Document", "42").map(&:id)
    item_99 = @archive.timeline("Document", "99").map(&:id)
    refute_includes item_42, "77"
    assert_equal %w[77], item_99
  end

  def test_report_states_evidence_uncertainty_and_rollback_separately
    output = PaperTrailAudit::Report.new(@archive).render
    assert_includes output, "同时间戳版本核对"
    assert_includes output, "不作判断"
    assert_includes output, "回滚记录区分与核验"
    assert_includes output, "X-204"
    assert_includes output, "缺口"
  end
end
