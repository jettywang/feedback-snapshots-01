# frozen_string_literal: true

# Repeatable fault drill for Sidekiq minute metrics window attribution.
#
# This test drives the REAL Sidekiq metrics middleware, ExecutionTracker#flush
# and Sidekiq::Metrics::Query through MetricsDrill's controlled clock and
# recording Redis double. It needs no running Redis and no redis-client gem:
# the drill boot loads the repository's real metric source files directly with
# a minimal offline Sidekiq boot shim.
#
# Run directly (works with the system minitest):
#   ruby test/metrics_window_drill_test.rb
# Or as part of the repository suite (Gemfile pins minitest < 6):
#   bundle exec rake test TEST=test/metrics_window_drill_test.rb

require_relative "../drills/metrics-window/lib/metrics_drill/boot"
require "minitest/autorun"
require "tmpdir"
require "fileutils"
require "json"

class MetricsWindowDrillTest < Minitest::Test
  W0_BUCKET = "2026-12-04T03:04:00Z"
  W1_BUCKET = "2026-12-04T03:05:00Z"

  def setup
    @artifact_dir = Dir.mktmpdir("sidekiq-metrics-drill-")
    @report = MetricsDrill::Runner.new(output_root: @artifact_dir).run
  end

  def teardown
    FileUtils.remove_entry(@artifact_dir) if @artifact_dir && Dir.exist?(@artifact_dir)
  end

  def test_all_drill_invariant_checks_pass
    failed = @report["checks"].reject { |check| check["ok"] }
    assert_equal [], failed, failed.map { |check| "#{check["name"]}: #{check["detail"]}" }.join("\n")
    assert @report["checks"].size >= 29
  end

  def test_artifacts_are_written_with_writes_and_readbacks_separated
    expected = %w[
      DRILL_REPORT.md
      run-manifest.json
      scenario-not_accepted/commands.jsonl
      scenario-not_accepted/redis-store-after-w0-fault.json
      scenario-not_accepted/query-incident.json
      scenario-not_accepted/query-recovery.json
      scenario-ack_lost/commands.jsonl
      scenario-ack_lost/redis-store-after-w0-fault.json
      scenario-ack_lost/query-incident.json
      scenario-ack_lost/query-recovery.json
      scenario-ack_lost/fault-events.json
    ]
    expected.each do |relative|
      path = File.join(@artifact_dir, relative)
      assert File.file?(path), "missing artifact #{relative}"
    end

    manifest = JSON.parse(File.read(File.join(@artifact_dir, "run-manifest.json")))
    assert_equal true, manifest["all_passed"]

    File.readlines(File.join(@artifact_dir, "scenario-not_accepted/commands.jsonl")).each do |line|
      JSON.parse(line)
    end
  end

  def test_cross_boundary_success_duration_is_attributed_to_new_window
    scenario = @report["scenarios"]["ack_lost"]
    w1 = scenario["window_table"]["recovery"][W1_BUCKET]

    assert_equal 2, w1["p"], "W1 samples = CrossBoundary success + NewWindowFail failure"
    assert_equal 1, w1["f"]
    assert_equal 1, w1["success"]
    assert_equal 280, w1["ms_sum"]
    assert_equal 1, w1["hist_by_label"]["335ms"], "280ms lands in the 335ms histogram bucket"

    cross = scenario["ledger"].find { |job| job["klass"] == "Drill::CrossBoundary" }
    assert_equal "success", cross["status"]
    assert_equal "335ms", cross["bucket_label"]
    assert_includes cross["attributed_window"], "W1"
  end

  def test_adjacent_window_normal_success_and_failure_are_counted_separately
    scenario = @report["scenarios"]["ack_lost"]
    w0 = scenario["window_table"]["recovery"][W0_BUCKET]
    w1 = scenario["window_table"]["recovery"][W1_BUCKET]

    assert_equal 1, w0["p"]
    assert_equal 0, w0["f"]
    assert_equal 12, w0["ms_sum"]
    assert_equal 1, w0["hist_by_label"]["20ms"], "12ms lands in the 20ms bucket"

    fail_job = scenario["ledger"].find { |job| job["klass"] == "Drill::NewWindowFail" }
    assert_equal "failed", fail_job["status"]
    assert_nil fail_job["duration_ms"], "failed jobs carry no recorded duration"
    assert_nil fail_job["bucket_label"], "failed jobs must not get a histogram bucket"
    assert_equal 1, w1["by_job"]["Drill::NewWindowFail"]["f"]
    assert_equal 0, w1["by_job"]["Drill::NewWindowFail"]["ms"], "failed jobs contribute zero timing to the window sum"
    fail_series = scenario["recovery_query"]["for_jobs"]["Drill::NewWindowFail"]["series"]
    assert_equal %w[f p], fail_series.keys.sort, "failure job query series must contain only p and f"
  end

  def test_storage_not_accepted_leaves_w0_unconfirmed_until_redrive
    scenario = @report["scenarios"]["not_accepted"]
    w0_refresh = scenario["refreshes"].first

    assert_equal "storage_not_accepted", w0_refresh["outcome"]
    assert_equal "MetricsDrill::RecordingRedis::StorageNotAccepted", w0_refresh["error_class"]

    incident_w0 = scenario["window_table"]["incident"][W0_BUCKET]
    assert_equal 0, incident_w0["p"]
    assert_equal 0, incident_w0["ms_sum"]
    assert_equal 0, incident_w0["hist_total"]

    post_fault_store = scenario["store_after_w0_refresh"]
    assert_nil post_fault_store["hashes"]["j|261204|3:04"]
    assert_nil post_fault_store["bitfields"]["h|Drill::OldWindowOk-4-3:4"]

    rejected_attempt = scenario["command_log"].find do |entry|
      entry["command"] == "BITFIELD" && entry["key"] == "h|Drill::OldWindowOk-4-3:4" &&
        entry["applied"] == false
    end
    refute_nil rejected_attempt

    recovery_w0 = scenario["window_table"]["recovery"][W0_BUCKET]
    assert_equal 1, recovery_w0["p"]
    assert_equal 12, recovery_w0["ms_sum"]
    assert_equal 1, recovery_w0["hist_by_label"]["20ms"]
    assert_equal "redrive_w0_sample", scenario["recovery_steps"].first["action"]
  end

  def test_accepted_but_ack_lost_is_confirmed_by_readback_without_replay
    scenario = @report["scenarios"]["ack_lost"]
    w0_refresh = scenario["refreshes"].first

    assert_equal "ack_lost", w0_refresh["outcome"]
    assert_equal "MetricsDrill::RecordingRedis::AckLost", w0_refresh["error_class"]

    post_fault_store = scenario["store_after_w0_refresh"]
    assert_equal "1", post_fault_store["hashes"]["j|261204|3:04"]["Drill::OldWindowOk|p"]
    assert_equal "12", post_fault_store["hashes"]["j|261204|3:04"]["Drill::OldWindowOk|ms"]
    assert_equal 1, post_fault_store["bitfields"]["h|Drill::OldWindowOk-4-3:4"].first

    incident_w0 = scenario["window_table"]["incident"][W0_BUCKET]
    assert_equal 1, incident_w0["p"]
    assert_equal 12, incident_w0["ms_sum"]
    assert_equal 1, incident_w0["hist_by_label"]["20ms"]

    recovery_w0 = scenario["window_table"]["recovery"][W0_BUCKET]
    assert_equal 1, recovery_w0["p"], "read-back confirmation must not double-count W0"
    assert_equal "readback_confirm_only", scenario["recovery_steps"].first["action"]
    assert_equal true, scenario["recovery_steps"].first["do_not_replay"]

    fault = scenario["fault_events"].find { |event| event["kind"] == "ack_lost" }
    refute_nil fault
    assert_equal true, fault["store_applied"]
  end

  def test_query_readback_matches_real_query_api_shape
    scenario = @report["scenarios"]["ack_lost"]
    query = scenario["recovery_query"]

    assert_equal "minutely", query["granularity"]
    assert_includes query["for_jobs"].keys, "Drill::CrossBoundary"
    hist = query["for_jobs"]["Drill::CrossBoundary"]["hist"][W1_BUCKET]
    assert_equal 26, hist.size
    # Query applies Histogram#fetch(...).reverse; the 280ms bucket index 7
    # therefore appears at reversed index 25 - 7 = 18.
    assert_equal 1, hist[18]
  end
end
