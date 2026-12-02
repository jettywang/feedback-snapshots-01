# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../../migration_diagnostic/diagnostic'
require_relative '../../migration_diagnostic/report'

# 迁移诊断的可执行回归：用同一内存 Rack 栈与只记录调用的名单替身，
# 固化四种判据（回调未调用 / 明确拒绝 / 名单故障终止 / 下一组生效）
# 以及静态规则排列与组序变换的真实匹配顺序。
class MigrationDiagnosticTest < Minitest::Test
  def setup
    @diagnostic = MigrationDiagnostic::Diagnostic.new.run
    @report = @diagnostic.report
    @main = @diagnostic.main_results
    @lab = @diagnostic.lab_results
  end

  def main_result(id)
    @main.find { |result| result[:scenario][:id] == id }
  end

  def lab_result(id)
    @lab.find { |result| result[:scenario][:id] == id }
  end

  def test_self_check_reports_all_expectations_met
    assert @report[:expectations_met],
           "诊断自检失败: #{@report[:mismatches].join('; ')}"
    assert_empty @report[:mismatches]
    assert_equal 11, @main.size
    assert_equal 9, @lab.size
  end

  def test_static_string_before_callback_never_calls_list_and_keeps_app_route
    preflight = main_result('T01')
    actual = main_result('T02')

    assert_equal 'callback_never_called_static_short_circuit', preflight[:diagnosis]
    assert_equal 0, preflight[:list_calls_count]
    assert_equal 200, preflight[:status]
    assert_equal 'https://static.confirmed.example',
                 preflight[:headers]['access-control-allow-origin']
    assert_equal 'GET, POST, OPTIONS', preflight[:headers]['access-control-allow-methods']
    assert_equal 'true', preflight[:headers]['access-control-allow-credentials']
    refute preflight[:app_ran], '预检按 Rack::Cors 语义在中间件内短路，不调用内层应用'
    assert preflight[:cors][:preflight] && preflight[:cors][:hit]

    assert_equal 'callback_never_called_static_short_circuit', actual[:diagnosis]
    assert_equal 0, actual[:list_calls_count]
    assert actual[:app_ran], '已确认无需名单的实际请求必须仍能运行内层应用'
    assert_equal 200, actual[:status]
    assert_equal 'https://static.confirmed.example',
                 actual[:headers]['access-control-allow-origin']
    assert_equal '1', actual[:headers]['x-diagnostic-app-ran']
  end

  def test_dynamic_list_allow_hits_migration_group_for_preflight_and_get
    preflight = main_result('T03')
    actual = main_result('T04')
    recovery = main_result('T11')

    [preflight, actual, recovery].each do |result|
      assert_equal 'dynamic_allow_hit', result[:diagnosis]
      assert_equal 1, result[:list_calls_count]
      assert_equal 'allow', result[:list_calls].first[:planned]
      assert_equal 'allow', result[:list_calls].first[:outcome]
      assert_equal true, result[:cors][:hit]
      assert_equal 'https://dynamic.allow.example',
                   result[:headers]['access-control-allow-origin']
    end

    assert_equal 'x-dynamic-token', preflight[:headers]['access-control-allow-headers']
    assert_equal true, actual[:app_ran]
    assert_equal 9, recovery[:list_calls].first[:seq], '恢复请求对应按访问次数脚本的第 9 次调用'
  end

  def test_explicit_deny_is_a_clean_miss_observable_in_result_and_headers
    preflight = main_result('T05')
    actual = main_result('T06')

    [preflight, actual].each do |result|
      assert_equal 'explicit_deny_no_match', result[:diagnosis]
      assert_equal 1, result[:list_calls_count]
      call = result[:list_calls].first
      assert_equal 'deny', call[:planned]
      assert_equal 'deny', call[:outcome]
      assert_equal result[:scenario][:id], call[:request_id]
      refute result[:raised]
      assert_equal false, result[:cors][:hit]
      assert_equal 'no-origin', result[:cors][:miss_reason]
      refute result[:headers].key?('access-control-allow-origin')
    end

    assert_equal 200, preflight[:status], '预检拒绝在 Rack::Cors 中仍是 200，但 CORS 头为空'
    assert_equal({}, preflight[:headers])
    assert_equal false, preflight[:app_ran]

    assert_equal 200, actual[:status]
    assert actual[:app_ran], '非预检请求被 CORS 拒绝时内层应用仍会被调用'
    assert_equal 'Origin', actual[:headers]['vary']
  end

  def test_list_outage_propagates_and_skips_inner_app_in_original_implementation
    actual = main_result('T09')
    preflight = main_result('T10')

    [actual, preflight].each do |result|
      assert_equal 'list_unavailable_terminated', result[:diagnosis]
      assert result[:raised]
      assert_equal 'MigrationDiagnostic::ListUnavailable', result[:error_class]
      assert_nil result[:status]
      assert_equal 1, result[:list_calls_count]
      assert_equal 'outage', result[:list_calls].first[:outcome]
      assert_includes result[:backtrace].join("\n"), 'lib/rack/cors/resources.rb:44'
      assert_includes result[:backtrace].join("\n"), 'lib/rack/cors.rb'
      refute result[:app_ran]
    end

    assert_includes actual[:error_message], 'call #7'
    assert_includes preflight[:error_message], 'call #8'
  end

  def test_next_group_takes_effect_after_explicit_deny_with_distinct_headers
    preflight = main_result('T07')
    actual = main_result('T08')

    [preflight, actual].each do |result|
      assert_equal 'deny_then_next_group_effective', result[:diagnosis]
      assert_equal 1, result[:list_calls_count]
      assert_equal 'deny', result[:list_calls].first[:outcome]
      assert_equal 'https://legacy.partner.example',
                   result[:headers]['access-control-allow-origin']
      assert_equal 'GET', result[:headers]['access-control-allow-methods']
      refute result[:headers].key?('access-control-allow-credentials'),
             '胜出的是只允许 GET、不开 credentials 的第二组'
      assert result[:cors][:hit]
    end

    assert_equal 'x-legacy-token', preflight[:headers]['access-control-allow-headers']
    assert_equal true, actual[:app_ran]
    assert_equal '/legacy/reports', actual[:app_invocations].first[:path]
  end

  def test_call_attribution_is_closed_and_never_uses_extra_calls
    assert_equal 9, @diagnostic.main_list.calls.size

    sliced_total = @main.sum { |result| result[:list_calls_count] }
    assert_equal @diagnostic.main_list.calls.size, sliced_total

    call_request_ids = @diagnostic.main_list.calls.map { |call| call[:request_id] }.uniq.sort
    expected_call_ids = MigrationDiagnostic::MAIN_TIMELINE
      .select { |scenario| scenario[:list_calls_expected] == 1 }
      .map { |scenario| scenario[:id] }
      .sort
    assert_equal expected_call_ids, call_request_ids

    @main.each do |result|
      result[:list_calls].each do |call|
        assert_equal result[:scenario][:id], call[:request_id]
      end
    end
  end

  def test_static_rule_permutation_changes_callback_surface
    p1 = lab_result('P1')
    p2 = lab_result('P2')
    p3 = lab_result('P3')

    assert_equal 'static_first_callback_skipped', p1[:diagnosis]
    assert_equal 0, p1[:list_calls_count]
    assert p1[:app_ran]

    assert_equal 'callback_first_list_allowed', p2[:diagnosis]
    assert_equal 1, p2[:list_calls_count]
    assert_equal 'allow', p2[:list_calls].first[:outcome]
    assert p2[:app_ran]

    assert_equal 'callback_first_failure_terminates', p3[:diagnosis]
    assert p3[:raised]
    assert_equal 'MigrationDiagnostic::ListUnavailable', p3[:error_class]
    refute p3[:app_ran], '回调排在静态字符串之前时，名单故障会连字面静态路线一起终止'
  end

  def test_group_order_determines_winning_rule_and_short_circuits_later_groups
    g1 = lab_result('G1')
    g2 = lab_result('G2')

    assert_equal 'first_group_wins_later_group_skipped', g1[:diagnosis]
    assert_equal 'GET', g1[:headers]['access-control-allow-methods']
    refute g1[:headers].key?('access-control-allow-credentials')
    assert_equal 0, g1[:list_calls_count], '第一组胜出时第二组的哨兵回调不应被求值'

    assert_equal 'swapped_group_wins_with_callback', g2[:diagnosis]
    assert_equal 'GET, POST', g2[:headers]['access-control-allow-methods']
    assert_equal 'true', g2[:headers]['access-control-allow-credentials']
    assert_equal 1, g2[:list_calls_count]
  end

  def test_pure_static_permutation_is_equivalent_for_distinct_exact_origins
    s1 = lab_result('S1')
    s2 = lab_result('S2')

    assert_equal 'static_permutation_equivalent', s1[:diagnosis]
    assert_equal 'static_permutation_equivalent', s2[:diagnosis]
    assert_equal 'https://b.example', s1[:headers]['access-control-allow-origin']
    assert_equal 'https://b.example', s2[:headers]['access-control-allow-origin']
  end

  def test_cross_group_outage_kills_later_static_group_until_group_order_fixed
    x1 = lab_result('X1')
    x2 = lab_result('X2')

    assert_equal 'cross_group_outage_terminates_later_group', x1[:diagnosis]
    assert x1[:raised]
    refute x1[:app_ran], '前组动态回调裸异常会拖死后组本可服务的 /legacy 流量'

    assert_equal 'static_group_first_shields_dynamic_outage', x2[:diagnosis]
    refute x2[:raised]
    assert_equal 0, x2[:list_calls_count], '静态组前置后动态故障名单根本不被该请求触及'
    assert x2[:app_ran]
    assert_equal 'GET', x2[:headers]['access-control-allow-methods']
    assert_equal 'https://legacy.partner.example',
                 x2[:headers]['access-control-allow-origin']
  end
end
