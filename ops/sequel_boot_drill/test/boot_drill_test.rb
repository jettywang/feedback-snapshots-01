# frozen-string-literal: true
require "json"
require "minitest/autorun"
require "minitest/global_expectations"

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
$LOAD_PATH.unshift(File.expand_path("../../../lib", __dir__))

require "ops_drill"

class BootDrillTest < Minitest::Test
  def boot(generation, fail_second)
    OpsDrill.boot(:generation => generation, :fail_second => fail_second, :adapter => :mock)
  end

  def test_failed_generation_never_becomes_ready
    evidence = boot("test-gen-1", true)
    readiness = evidence["readiness"]

    refute readiness["ready"]
    assert_includes readiness["reasons"], "aborted"
    assert_includes readiness["reasons"], "second_not_ready"
    assert_includes readiness["reasons"], "not_frozen"
    assert_equal "rejected", evidence["request"]["outcome"]
    assert_equal false, evidence["state"]["database_frozen"]
    assert_nil readiness["freeze"]
    assert_nil readiness["first_query"]
  end

  def test_registered_extension_is_not_readiness
    evidence = boot("test-gen-1", true)
    readiness = evidence["readiness"]

    # Sequel did register both extension names, but readiness must stay false
    # and the request must still be rejected.
    assert_includes readiness["registered_extensions"], "ops_drill_gate"
    assert_includes readiness["registered_extensions"], "ops_drill_second_check"
    refute readiness["ready"]
    assert_equal "rejected", evidence["request"]["outcome"]

    failed_call = readiness["extension_calls"].find { |call| call["outcome"] == "failed" }
    refute_nil failed_call
  end

  def test_successful_generation_checks_then_freezes_then_serves
    evidence = boot("test-gen-2", false)
    readiness = evidence["readiness"]

    assert readiness["ready"]
    assert_equal [], readiness["reasons"]
    assert_equal "served", evidence["request"]["outcome"]
    assert readiness["checked_connections"].any?

    first_query = readiness["first_query"]
    refute_nil first_query
    assert_equal true, first_query["connection_checked"]
    assert_equal 1, first_query["ordinal"]
    assert_includes readiness["checked_connections"], first_query["connection_id"]

    freeze = readiness["freeze"]
    assert_equal true, freeze["after"]["database_frozen"]
    assert_equal true, freeze["after"]["opts_frozen"]
    assert_equal true, freeze["after"]["pool_frozen"]
    assert_equal false, freeze["before"]["database_frozen"]

    # The readiness record comes from per-connection checks and the first
    # ordinary query, not from the extension names Sequel registered.
    checks = evidence["state"]["connection_checks"]
    refute_empty checks
    checks.each do |check|
      assert_equal "test-gen-2", check["generation"]
      assert_equal evidence["pool_object_id"], check["pool_id"]
      assert_equal "SELECT 1 AS ops_drill_gate_check", check["sql"]
      assert check["ok"]
    end
    refute_equal "SELECT 1 AS ops_drill_gate_check", first_query["sql"]
    assert_equal "SELECT * FROM requests WHERE (id = 1)", first_query["sql"]
    assert_equal evidence["pool_object_id"], first_query["pool_id"]
  end

  def test_second_extension_runs_its_own_real_check_before_failure
    evidence = boot("test-gen-1", true)
    setup_queries = evidence["state"]["second_setup_queries"]

    refute_empty setup_queries
    assert_equal ["SELECT 1 AS ops_drill_second_check"], setup_queries.map { |q| q["sql"] }
    assert_nil evidence.dig("readiness", "second_check")
    failed_call = evidence.dig("readiness", "extension_calls").find { |c| c["outcome"] == "failed" }
    refute_nil failed_call
    assert_equal "ops_drill_second_check", failed_call["name"]
  end

  def test_second_generation_does_not_inherit_first_generation_state
    first = boot("test-gen-1", true)
    second = boot("test-gen-2", false)

    refute_equal first["database_object_id"], second["database_object_id"]
    refute_equal first["pool_object_id"], second["pool_object_id"]

    second_connection_ids = second["readiness"]["checked_connections"]
    first_connection_ids = first["readiness"]["checked_connections"]
    assert_empty second_connection_ids & first_connection_ids

    assert_equal "aborted", first["state"]["phase"]
    assert_equal false, first["state"]["second_ready"]
    assert_equal "frozen", second["state"]["phase"]
    assert_equal true, second["state"]["second_ready"]
  end

  def test_stale_handle_cannot_borrow_new_generation_readiness
    OpsDrill.handles.clear
    OpsDrill.boot(:generation => "test-gen-1", :fail_second => true,
      :adapter => :mock, :remember => true)
    OpsDrill.boot(:generation => "test-gen-2", :fail_second => false,
      :adapter => :mock, :remember => true)

    stale = OpsDrill.handles["test-gen-1"]
    refute_nil stale
    before = OpsDrill.snapshot(stale)

    begin
      stale[:requests].where(:id => 1).all
      flunk "stale generation served a request after a new generation became ready"
    rescue Sequel::OpsDrillGate::NotReady => e
      assert_match(/aborted/, e.message)
    end

    after = OpsDrill.snapshot(stale)
    assert_equal false, after["readiness"]["ready"]
    assert_equal false, after["state"]["database_frozen"]
    assert_equal 0, after["state"]["query_checks"].length
    assert_operator after["state"]["rejected_queries"].length, :>, 0
    # Any connection made after the failure is still only a per-generation
    # check record; it never turns the aborted generation ready.
    refute_empty after["readiness"]["checked_connections"]
    assert_equal "aborted", after["state"]["phase"]
  end

  def test_failed_object_is_sealed_against_later_requests
    evidence = boot("test-gen-1", true)
    assert_equal "aborted", evidence["state"]["phase"]
    assert_equal false, evidence["state"]["second_ready"]

    rejected = evidence["readiness"]["rejected_queries"]
    assert rejected.length >= 1
    assert_equal "aborted", rejected.first["reason"]
    assert_equal evidence["readiness"]["checked_connections"].first, rejected.first["connection_id"]
  end

  def test_report_verdict_passes_for_isolated_runs
    report_path = File.expand_path("../artifacts/boot_report.json", __dir__)
    skip "run ops/sequel_boot_drill/bin/drill first to generate the report" unless File.exist?(report_path)

    report = JSON.parse(File.read(report_path))
    assert report["verdict"]["pass"], "report verdict failed: #{report["verdict"]["checks"].inspect}"
    assert_equal 2, report["generations"].length
    assert_equal [false, true], report["generations"].map { |g| g["readiness"]["ready"] }
  end
end
