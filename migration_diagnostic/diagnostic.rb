# frozen_string_literal: true

# Rack::Cors 固定来源 -> 动态名单迁移的可执行诊断。
#
# 全部请求都在同一个内存 Rack 栈（同一个 Rack::Cors 实例、同一组规则、
# 同一个 RecordingList 替身）内完成，不绑定端口、不发起网络请求。
# 诊断只读取名单替身自己记录的调用流水；每个请求的结论只由
# “该次 Rack 调用期间”产生的调用切片解释，绝不事后再调一次名单。

require 'json'
require 'rack'
require 'rack/mock'
require_relative '../lib/rack/cors'

module MigrationDiagnostic
  VERSION = '1.0.0'

  # 模拟外部名单短时不可用（超时 / 503 / 连接失败）。
  class ListUnavailable < StandardError; end

  # 只记录调用的本地名单替身。
  # 它没有任何网络行为；返回值完全由“第几次访问”（内部调用序号）决定：
  #   script[ordinal - 1] ∈ [:allow, :deny, :outage]
  # 每次被 Rack::Cors 的来源回调调用时，先落一条记录（包括随后抛出故障
  # 的那一次），再按脚本返回 true / false / 抛出 ListUnavailable。
  class RecordingList
    attr_reader :name, :script, :calls

    def initialize(script, name: 'local-origin-list-double')
      @name = name
      @script = Array(script).freeze
      @calls = []
      @ordinal = 0
    end

    def check(origin, env = nil)
      @ordinal += 1
      ordinal = @ordinal
      planned = @script.fetch(ordinal - 1) do
        raise ListUnavailable, "#{@name}: script exhausted at call ##{ordinal}"
      end

      record = {
        seq: ordinal,
        request_id: env ? env['rack.diagnostic.request-id'] : nil,
        origin: origin.to_s,
        planned: planned.to_s,
        outcome: nil,
        error_class: nil,
        error_message: nil
      }
      @calls << record

      case planned
      when :allow
        record[:outcome] = 'allow'
        true
      when :deny
        record[:outcome] = 'deny'
        false
      when :outage
        message = "#{@name} short unavailable on call ##{ordinal} (simulated timeout/503)"
        record[:outcome] = 'outage'
        record[:error_class] = ListUnavailable.name
        record[:error_message] = message
        raise ListUnavailable, message
      else
        raise ArgumentError, "unknown scripted list outcome: #{planned.inspect}"
      end
    end
  end

  # 被 CORS 中间件保护的内层应用：记录自己是否真的运行。
  class LedgerApp
    attr_reader :invocations

    def initialize(marker)
      @marker = marker
      @invocations = []
    end

    def call(env)
      @invocations << {
        request_id: env['rack.diagnostic.request-id'],
        method: env[Rack::Cors::REQUEST_METHOD],
        path: env[Rack::Cors::PATH_INFO]
      }
      [
        200,
        {
          'content-type' => 'application/json',
          'x-diagnostic-app' => @marker,
          'x-diagnostic-app-ran' => '1'
        },
        ['{"ok":true,"served_by":"inner-application"}']
      ]
    end
  end

  STATIC_ORIGIN = 'https://static.confirmed.example'
  LEGACY_ORIGIN = 'https://legacy.partner.example'
  LEGACY_SECOND_ORIGIN = 'https://legacy.internal.example'
  DYNAMIC_ALLOW_ORIGIN = 'https://dynamic.allow.example'
  DENIED_ORIGIN = 'https://denied.stranger.example'
  OUTAGE_ORIGIN = 'https://dynamic.outage.example'
  SHARED_ORIGIN = 'https://shared.example'

  # 主时间线：同一个栈、同一个名单替身，按顺序发 11 个真实请求。
  # list_action 为 :none 表示该请求预期在静态字符串处短路、回调零调用；
  # 其余动作按出现顺序构成名单的“按访问次数”脚本。
  MAIN_TIMELINE = [
    {
      id: 'T01', title: '预检 / 已确认静态来源（字符串排在回调前）',
      kind: :preflight, method: 'OPTIONS', path: '/api/orders', origin: STATIC_ORIGIN,
      request_headers: { Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD => 'GET' },
      list_action: :none, list_calls_expected: 0, expect_app_runs: false,
      expected_diagnosis: 'callback_never_called_static_short_circuit'
    },
    {
      id: 'T02', title: '实际请求 / 已确认静态来源（无需名单路线）',
      kind: :actual, method: 'GET', path: '/api/orders', origin: STATIC_ORIGIN,
      request_headers: {},
      list_action: :none, list_calls_expected: 0, expect_app_runs: true,
      expected_diagnosis: 'callback_never_called_static_short_circuit'
    },
    {
      id: 'T03', title: '预检 / 动态名单第 1 次访问返回允许',
      kind: :preflight, method: 'OPTIONS', path: '/api/orders', origin: DYNAMIC_ALLOW_ORIGIN,
      request_headers: {
        Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD => 'GET',
        Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_HEADERS => 'x-dynamic-token'
      },
      list_action: :allow, list_calls_expected: 1, expect_app_runs: false,
      expected_diagnosis: 'dynamic_allow_hit'
    },
    {
      id: 'T04', title: '实际请求 / 动态名单第 2 次访问返回允许',
      kind: :actual, method: 'GET', path: '/api/orders', origin: DYNAMIC_ALLOW_ORIGIN,
      request_headers: {},
      list_action: :allow, list_calls_expected: 1, expect_app_runs: true,
      expected_diagnosis: 'dynamic_allow_hit'
    },
    {
      id: 'T05', title: '预检 / 名单第 3 次访问明确拒绝，且无后续组',
      kind: :preflight, method: 'OPTIONS', path: '/api/orders', origin: DENIED_ORIGIN,
      request_headers: { Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD => 'GET' },
      list_action: :deny, list_calls_expected: 1, expect_app_runs: false,
      expected_diagnosis: 'explicit_deny_no_match'
    },
    {
      id: 'T06', title: '实际请求 / 名单第 4 次访问明确拒绝',
      kind: :actual, method: 'GET', path: '/api/orders', origin: DENIED_ORIGIN,
      request_headers: {},
      list_action: :deny, list_calls_expected: 1, expect_app_runs: true,
      expected_diagnosis: 'explicit_deny_no_match'
    },
    {
      id: 'T07', title: '预检 / 第 5 次拒绝后由第二组静态规则接管',
      kind: :preflight, method: 'OPTIONS', path: '/legacy/reports', origin: LEGACY_ORIGIN,
      request_headers: {
        Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD => 'GET',
        Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_HEADERS => 'x-legacy-token'
      },
      list_action: :deny, list_calls_expected: 1, expect_app_runs: false,
      expected_diagnosis: 'deny_then_next_group_effective'
    },
    {
      id: 'T08', title: '实际请求 / 第 6 次拒绝后第二组真实生效',
      kind: :actual, method: 'GET', path: '/legacy/reports', origin: LEGACY_ORIGIN,
      request_headers: {},
      list_action: :deny, list_calls_expected: 1, expect_app_runs: true,
      expected_diagnosis: 'deny_then_next_group_effective'
    },
    {
      id: 'T09', title: '实际请求 / 名单第 7 次访问短时不可用（抛异常）',
      kind: :actual, method: 'GET', path: '/api/orders', origin: OUTAGE_ORIGIN,
      request_headers: {},
      list_action: :outage, list_calls_expected: 1, expect_app_runs: false,
      expected_diagnosis: 'list_unavailable_terminated'
    },
    {
      id: 'T10', title: '预检 / 名单第 8 次访问短时不可用（抛异常）',
      kind: :preflight, method: 'OPTIONS', path: '/api/orders', origin: OUTAGE_ORIGIN,
      request_headers: { Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD => 'GET' },
      list_action: :outage, list_calls_expected: 1, expect_app_runs: false,
      expected_diagnosis: 'list_unavailable_terminated'
    },
    {
      id: 'T11', title: '实际请求 / 名单第 9 次访问恢复允许',
      kind: :actual, method: 'GET', path: '/api/orders', origin: DYNAMIC_ALLOW_ORIGIN,
      request_headers: {},
      list_action: :allow, list_calls_expected: 1, expect_app_runs: true,
      expected_diagnosis: 'dynamic_allow_hit'
    }
  ].freeze

  MAIN_SCRIPT = MAIN_TIMELINE.filter_map { |scenario| scenario[:list_action] unless scenario[:list_action] == :none }.freeze

  # 主栈：两组规则。第一组是迁移组（先静态字符串、后动态回调），
  # 第二组是自带静态规则的常备组。
  def self.build_main_stack(list, app)
    Rack::Cors.new(app) do
      allow do
        origins STATIC_ORIGIN, ->(origin, env) { list.check(origin, env) }
        resource '/api/*', methods: %i[get post options], headers: :any, credentials: true
      end

      allow do
        origins LEGACY_ORIGIN, LEGACY_SECOND_ORIGIN
        resource '/legacy/*', methods: %i[get], headers: %w[x-legacy-token]
      end
    end
  end

  def self.normalize_headers(headers)
    headers.each_with_object({}) do |(key, value), normalized|
      normalized[key.to_s.downcase] = value.is_a?(Array) ? value.join(', ') : value.to_s
    end
  end

  def self.read_body(body)
    return nil if body.nil?

    body.respond_to?(:each) ? body.each.to_a.join : body.to_s
  end

  # 在一个内存 Rack 栈上执行单个请求。
  # 调用归因只使用请求前后的 list.calls 边界切片，不触发任何额外名单调用。
  def self.execute(stack, app, list, scenario)
    env = Rack::MockRequest.env_for(scenario[:path], method: scenario[:method])
    env[Rack::Cors::HTTP_ORIGIN] = scenario[:origin]
    env['rack.diagnostic.request-id'] = scenario[:id]
    (scenario[:request_headers] || {}).each { |key, value| env[key] = value }

    calls_before = list.calls.size
    app_before = app.invocations.size

    outcome =
      begin
        status, raw_headers, body = stack.call(env)
        {
          raised: false,
          status: status,
          headers: normalize_headers(raw_headers),
          body: read_body(body)
        }
      rescue StandardError => error
        {
          raised: true,
          status: nil,
          headers: {},
          body: nil,
          error_class: error.class.name,
          error_message: error.message,
          backtrace: error.backtrace.first(8)
        }
      end

    list_calls = list.calls.drop(calls_before)
    app_invocations = app.invocations.drop(app_before)
    cors_result = env[Rack::Cors::ENV_KEY]

    {
      scenario: scenario,
      raised: outcome[:raised],
      status: outcome[:status],
      headers: outcome[:headers],
      body: outcome[:body],
      error_class: outcome[:error_class],
      error_message: outcome[:error_message],
      backtrace: outcome[:backtrace],
      cors: cors_result ? {
        hit: cors_result.hit?,
        preflight: cors_result.preflight?,
        miss_reason: cors_result.miss_reason
      } : nil,
      list_calls: list_calls,
      list_calls_count: list_calls.size,
      app_ran: app_invocations.any?,
      app_invocations: app_invocations
    }
  end

  def self.cors_hit?(result)
    result[:cors] && result[:cors][:hit] == true &&
      !result[:headers]['access-control-allow-origin'].nil?
  end

  # 主时间线判据：完全由本次请求的证据计算，不引用其它请求的结果。
  def self.classify_main(result)
    scenario = result[:scenario]

    if result[:raised] && result[:error_class] == "#{name}::ListUnavailable"
      return 'list_unavailable_terminated'
    end

    if result[:list_calls_count].zero? &&
       result[:headers]['access-control-allow-origin'] == scenario[:origin] &&
       cors_hit?(result)
      return 'callback_never_called_static_short_circuit'
    end

    call = result[:list_calls].first
    if result[:list_calls_count] == 1 && call && call[:planned] == 'deny'
      if next_group_won?(result)
        return 'deny_then_next_group_effective'
      end
      return 'explicit_deny_no_match'
    end

    if result[:list_calls_count] == 1 && call && call[:planned] == 'allow' && cors_hit?(result)
      return 'dynamic_allow_hit'
    end

    'unexpected_observation'
  end

  # 第二组（自带规则）真实接管的可观察特征：
  # 组 B 资源只允许 GET、不带 credentials，预检回显 x-legacy-token。
  def self.next_group_won?(result)
    headers = result[:headers]
    return false unless headers['access-control-allow-origin'] == LEGACY_ORIGIN

    headers['access-control-allow-methods'] == 'GET' &&
      headers.key?('access-control-allow-methods') &&
      !headers.key?('access-control-allow-credentials')
  end

  def self.lab_scenario(id, case_key, title, method, path, origin, expected, extra_headers = {}, expect_app_runs = true)
    {
      id: id, title: title, kind: method == 'OPTIONS' ? :preflight : :actual,
      method: method, path: path, origin: origin,
      request_headers: extra_headers, lab_case: case_key,
      expected_diagnosis: expected, list_calls_expected: nil, expect_app_runs: expect_app_runs
    }
  end

  # 排列变换实验：每个变体是独立内存栈 + 独立记录替身，
  # 用来暴露声明顺序对真实匹配顺序与回调调用面的影响。
  def self.run_order_lab
    results = []

    # P1：静态字符串在回调之前；名单脚本被武装为故障，但静态短路使回调零调用。
    list_p1 = RecordingList.new(%i[outage], name: 'lab-P1-list')
    app_p1 = LedgerApp.new('lab-P1-app')
    stack_p1 = Rack::Cors.new(app_p1) do
      allow do
        origins STATIC_ORIGIN, ->(origin, env) { list_p1.check(origin, env) }
        resource '/api/*', methods: %i[get], headers: :any
      end
    end
    scn_p1 = lab_scenario('P1', :p1_static_first, '静态规则在前、动态回调在后（替身已武装故障）',
                          'GET', '/api/orders', STATIC_ORIGIN, 'static_first_callback_skipped')
    results << classify_lab(execute(stack_p1, app_p1, list_p1, scn_p1))

    # P2：把回调挪到静态字符串之前；名单第 1 次访问允许。
    list_p2 = RecordingList.new(%i[allow], name: 'lab-P2-list')
    app_p2 = LedgerApp.new('lab-P2-app')
    stack_p2 = Rack::Cors.new(app_p2) do
      allow do
        origins ->(origin, env) { list_p2.check(origin, env) }, STATIC_ORIGIN
        resource '/api/*', methods: %i[get], headers: :any
      end
    end
    scn_p2 = lab_scenario('P2', :p2_callback_first_allow, '动态回调在前、静态字符串在后（名单允许）',
                          'GET', '/api/orders', STATIC_ORIGIN, 'callback_first_list_allowed')
    results << classify_lab(execute(stack_p2, app_p2, list_p2, scn_p2))

    # P3：同样回调在前，但名单第 1 次访问故障 -> 连字面静态来源路线也被终止。
    list_p3 = RecordingList.new(%i[outage], name: 'lab-P3-list')
    app_p3 = LedgerApp.new('lab-P3-app')
    stack_p3 = Rack::Cors.new(app_p3) do
      allow do
        origins ->(origin, env) { list_p3.check(origin, env) }, STATIC_ORIGIN
        resource '/api/*', methods: %i[get], headers: :any
      end
    end
    scn_p3 = lab_scenario('P3', :p3_callback_first_outage, '动态回调在前且名单故障（错误排列的爆炸半径）',
                          'GET', '/api/orders', STATIC_ORIGIN, 'callback_first_failure_terminates', {}, false)
    results << classify_lab(execute(stack_p3, app_p3, list_p3, scn_p3))

    # G1：组序 A(纯静态, 仅 GET) 在前，组 B(哨兵回调, GET+POST+credentials) 在后。
    sentinel_g1 = RecordingList.new(%i[allow], name: 'lab-G1-sentinel-group-b')
    app_g1 = LedgerApp.new('lab-G1-app')
    stack_g1 = Rack::Cors.new(app_g1) do
      allow do
        origins SHARED_ORIGIN
        resource '/shared/*', methods: %i[get]
      end
      allow do
        origins ->(origin, env) { sentinel_g1.check(origin, env) }
        resource '/shared/*', methods: %i[get post], credentials: true
      end
    end
    scn_g1 = lab_scenario('G1', :g1_first_group_wins, '组序：静态组(GET)在前，动态特征组在后',
                          'GET', '/shared/item', SHARED_ORIGIN, 'first_group_wins_later_group_skipped')
    results << classify_lab(execute(stack_g1, app_g1, sentinel_g1, scn_g1))

    # G2：交换两个 allow 组的顺序。
    sentinel_g2 = RecordingList.new(%i[allow], name: 'lab-G2-sentinel-group-a')
    app_g2 = LedgerApp.new('lab-G2-app')
    stack_g2 = Rack::Cors.new(app_g2) do
      allow do
        origins ->(origin, env) { sentinel_g2.check(origin, env) }
        resource '/shared/*', methods: %i[get post], credentials: true
      end
      allow do
        origins SHARED_ORIGIN
        resource '/shared/*', methods: %i[get]
      end
    end
    scn_g2 = lab_scenario('G2', :g2_swapped, '组序交换：动态特征组在前',
                          'GET', '/shared/item', SHARED_ORIGIN, 'swapped_group_wins_with_callback')
    results << classify_lab(execute(stack_g2, app_g2, sentinel_g2, scn_g2))

    # S1/S2：纯静态来源排列互换，验证精确字符串规则的顺序语义。
    null_recorder_s1 = RecordingList.new([], name: 'lab-S1-no-callback')
    app_s1 = LedgerApp.new('lab-S1-app')
    stack_s1 = Rack::Cors.new(app_s1) do
      allow do
        origins 'https://a.example', 'https://b.example'
        resource '/s/*', methods: %i[get]
      end
    end
    scn_s1 = lab_scenario('S1', :s1_static_order_default, '纯静态排列：a 在前、b 在后，请求 b',
                          'GET', '/s/item', 'https://b.example', 'static_permutation_equivalent')
    results << classify_lab(execute(stack_s1, app_s1, null_recorder_s1, scn_s1))

    null_recorder_s2 = RecordingList.new([], name: 'lab-S2-no-callback')
    app_s2 = LedgerApp.new('lab-S2-app')
    stack_s2 = Rack::Cors.new(app_s2) do
      allow do
        origins 'https://b.example', 'https://a.example'
        resource '/s/*', methods: %i[get]
      end
    end
    scn_s2 = lab_scenario('S2', :s2_static_order_reversed, '纯静态排列互换：b 在前、a 在后，请求 b',
                          'GET', '/s/item', 'https://b.example', 'static_permutation_equivalent')
    results << classify_lab(execute(stack_s2, app_s2, null_recorder_s2, scn_s2))

    # X1：与主栈同款组序（动态迁移组在前、全静态常备组在后），
    # 对 /legacy 流量把前组回调脚本化为故障——后组本可服务，却被前组异常跨组拖死。
    list_x1 = RecordingList.new(%i[outage], name: 'lab-X1-cross-group-list')
    app_x1 = LedgerApp.new('lab-X1-app')
    stack_x1 = Rack::Cors.new(app_x1) do
      allow do
        origins STATIC_ORIGIN, ->(origin, env) { list_x1.check(origin, env) }
        resource '/api/*', methods: %i[get post options], headers: :any, credentials: true
      end
      allow do
        origins LEGACY_ORIGIN, LEGACY_SECOND_ORIGIN
        resource '/legacy/*', methods: %i[get], headers: %w[x-legacy-token]
      end
    end
    scn_x1 = lab_scenario('X1', :x1_cross_group_outage, '跨组爆炸半径：前组回调故障，后组静态规则本可服务 /legacy',
                          'GET', '/legacy/reports', LEGACY_ORIGIN, 'cross_group_outage_terminates_later_group', {}, false)
    results << classify_lab(execute(stack_x1, app_x1, list_x1, scn_x1))

    # X2：把全静态常备组移到动态组之前；同一故障武装的动态组不再被 /legacy 流量触及。
    list_x2 = RecordingList.new(%i[outage], name: 'lab-X2-reordered-list')
    app_x2 = LedgerApp.new('lab-X2-app')
    stack_x2 = Rack::Cors.new(app_x2) do
      allow do
        origins LEGACY_ORIGIN, LEGACY_SECOND_ORIGIN
        resource '/legacy/*', methods: %i[get], headers: %w[x-legacy-token]
      end
      allow do
        origins STATIC_ORIGIN, ->(origin, env) { list_x2.check(origin, env) }
        resource '/api/*', methods: %i[get post options], headers: :any, credentials: true
      end
    end
    scn_x2 = lab_scenario('X2', :x2_static_group_first, '修复排列：静态常备组前置，动态组故障不影响 /legacy',
                          'GET', '/legacy/reports', LEGACY_ORIGIN, 'static_group_first_shields_dynamic_outage')
    results << classify_lab(execute(stack_x2, app_x2, list_x2, scn_x2))

    results
  end

  def self.classify_lab(result)
    case result[:scenario][:lab_case]
    when :p1_static_first
      label = if result[:raised]
                'unexpected_exception'
              elsif result[:list_calls_count].zero? && cors_hit?(result)
                'static_first_callback_skipped'
              else
                'unexpected_observation'
              end
    when :p2_callback_first_allow
      call = result[:list_calls].first
      label = if !result[:raised] && result[:list_calls_count] == 1 && call&.dig(:outcome) == 'allow' && cors_hit?(result)
                'callback_first_list_allowed'
              else
                'unexpected_observation'
              end
    when :p3_callback_first_outage
      call = result[:list_calls].first
      label = if result[:raised] && result[:error_class] == "#{name}::ListUnavailable" &&
                 !result[:app_ran] && call&.dig(:outcome) == 'outage'
                'callback_first_failure_terminates'
              else
                'unexpected_observation'
              end
    when :g1_first_group_wins
      headers = result[:headers]
      label = if !result[:raised] && cors_hit?(result) &&
                 headers['access-control-allow-methods'] == 'GET' &&
                 !headers.key?('access-control-allow-credentials') &&
                 result[:list_calls_count].zero?
                'first_group_wins_later_group_skipped'
              else
                'unexpected_observation'
              end
    when :g2_swapped
      headers = result[:headers]
      call = result[:list_calls].first
      label = if !result[:raised] && cors_hit?(result) &&
                 headers['access-control-allow-methods'] == 'GET, POST' &&
                 headers['access-control-allow-credentials'] == 'true' &&
                 result[:list_calls_count] == 1 && call&.dig(:outcome) == 'allow'
                'swapped_group_wins_with_callback'
              else
                'unexpected_observation'
              end
    when :s1_static_order_default, :s2_static_order_reversed
      label = if cors_hit?(result) && result[:headers]['access-control-allow-origin'] == 'https://b.example'
                'static_permutation_equivalent'
              else
                'unexpected_observation'
              end
    when :x1_cross_group_outage
      call = result[:list_calls].first
      label = if result[:raised] && result[:error_class] == "#{name}::ListUnavailable" &&
                 !result[:app_ran] && call&.dig(:outcome) == 'outage'
                'cross_group_outage_terminates_later_group'
              else
                'unexpected_observation'
              end
    when :x2_static_group_first
      headers = result[:headers]
      label = if !result[:raised] && result[:list_calls_count].zero? && cors_hit?(result) &&
                 headers['access-control-allow-origin'] == LEGACY_ORIGIN &&
                 headers['access-control-allow-methods'] == 'GET' &&
                 !headers.key?('access-control-allow-credentials')
                'static_group_first_shields_dynamic_outage'
              else
                'unexpected_observation'
              end
    else
      label = 'unexpected_observation'
    end
    result.merge(diagnosis: label)
  end

  def self.result_mismatches(result)
    scenario = result[:scenario]
    mismatches = []
    mismatches << "diagnosis=#{result[:diagnosis]} expected=#{scenario[:expected_diagnosis]}" if result[:diagnosis] != scenario[:expected_diagnosis]

    if scenario[:list_calls_expected] && result[:list_calls_count] != scenario[:list_calls_expected]
      mismatches << "list_calls=#{result[:list_calls_count]} expected=#{scenario[:list_calls_expected]}"
    end

    if scenario.key?(:expect_app_runs) && result[:app_ran] != scenario[:expect_app_runs]
      mismatches << "app_ran=#{result[:app_ran]} expected=#{scenario[:expect_app_runs]}"
    end

    mismatches
  end

  class Diagnostic
    attr_reader :main_list, :main_app, :main_stack, :main_results, :lab_results, :report

    def initialize
      @main_list = RecordingList.new(MAIN_SCRIPT, name: 'main-shared-origin-list')
      @main_app = LedgerApp.new('main-migration-stack-inner-app')
      @main_stack = MigrationDiagnostic.build_main_stack(@main_list, @main_app)
      @main_results = []
      @lab_results = []
      @report = nil
    end

    def run
      @main_results = MAIN_TIMELINE.map do |scenario|
        result = MigrationDiagnostic.execute(@main_stack, @main_app, @main_list, scenario)
        result.merge(diagnosis: MigrationDiagnostic.classify_main(result))
      end
      @lab_results = MigrationDiagnostic.run_order_lab
      @report = Report.build(self)
      self
    end

    def expectations_met?
      @report && @report[:expectations_met]
    end
  end
end
