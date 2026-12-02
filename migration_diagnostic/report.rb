# frozen_string_literal: true

require 'json'

module MigrationDiagnostic
  # 把一次诊断运行的证据渲染成控制台摘要、JSON 与 Markdown 报告。
  module Report
    module_function

    LABELS = {
      'callback_never_called_static_short_circuit' => '① callback 根本未调用：静态字符串短路，已确认无需名单',
      'dynamic_allow_hit' => '② 动态名单允许，迁移组真实命中',
      'explicit_deny_no_match' => '③ 明确拒绝：所有组均不匹配',
      'deny_then_next_group_effective' => '④ 明确拒绝后，下一组真实生效',
      'list_unavailable_terminated' => '⑤ 名单短时不可用：异常穿透，请求被直接终止',
      'static_first_callback_skipped' => '排列 P1：静态在前，回调零调用',
      'callback_first_list_allowed' => '排列 P2：回调在前，静态来源也产生名单调用',
      'callback_first_failure_terminates' => '排列 P3：回调在前遇故障，静态路线同样被终止',
      'first_group_wins_later_group_skipped' => '组序 G1：第一组胜出，后组完全不求值',
      'swapped_group_wins_with_callback' => '组序 G2：交换顺序后另一组胜出',
      'static_permutation_equivalent' => '纯静态排列互换：匹配结果等价',
      'cross_group_outage_terminates_later_group' => '实验 X1：前组名单故障跨组终止，后组静态规则未能接管',
      'static_group_first_shields_dynamic_outage' => '实验 X2：静态组前置后，同一名单故障被短路隔离'
    }.freeze

    def label(key)
      LABELS[key] || key
    end

    def serialize_result(result)
      scenario = result[:scenario]
      {
        id: scenario[:id],
        title: scenario[:title],
        kind: scenario[:kind].to_s,
        method: scenario[:method],
        path: scenario[:path],
        origin: scenario[:origin],
        request_headers: scenario[:request_headers],
        expected_diagnosis: scenario[:expected_diagnosis],
        diagnosis: result[:diagnosis],
        raised: result[:raised],
        status: result[:status],
        headers: result[:headers],
        body: result[:body],
        error_class: result[:error_class],
        error_message: result[:error_message],
        backtrace: result[:backtrace],
        cors: result[:cors],
        list_calls: result[:list_calls],
        list_calls_count: result[:list_calls_count],
        app_ran: result[:app_ran],
        app_invocations: result[:app_invocations]
      }
    end

    def build(diagnostic)
      main = diagnostic.main_results
      lab = diagnostic.lab_results
      all = main + lab
      mismatches = all.flat_map do |result|
        MigrationDiagnostic.result_mismatches(result).map { |message| "#{result[:scenario][:id]}: #{message}" }
      end

      {
        title: 'Rack::Cors 固定来源迁移动态名单 — 可执行迁移诊断',
        generated_by: 'migration_diagnostic/diagnose.rb',
        run_command: '.feedback/bundle-env exec ruby migration_diagnostic/diagnose.rb',
        environment: {
          ruby: RUBY_VERSION,
          ruby_engine: RUBY_ENGINE,
          rack_cors_version: Rack::Cors::VERSION,
          rack_version: Rack::VERSION,
          platform: RUBY_PLATFORM
        },
        stack_design: {
          execution_model: 'T01-T11 共用同一个内存 Rack::Cors 实例、同一组两条 allow 规则与同一个 RecordingList；P/G/S 为独立排列实验栈',
          group_a_migration: {
            declaration_order: [
              'literal string ' + STATIC_ORIGIN + ' (exact match, first)',
              'Proc callback -> RecordingList#check (count-scripted, last)'
            ],
            resources: ['/api/* : methods=GET,POST,OPTIONS; headers=:any; credentials=true']
          },
          group_b_standing_static: {
            declaration_order: [LEGACY_ORIGIN, LEGACY_SECOND_ORIGIN],
            resources: ['/legacy/* : methods=GET; headers=x-legacy-token']
          },
          list_script_by_call_ordinal: MAIN_SCRIPT
        },
        main_timeline: main.map { |result| serialize_result(result) },
        order_lab: lab.map { |result| serialize_result(result) },
        global_list_call_timeline: diagnostic.main_list.calls,
        expectations_met: mismatches.empty?,
        mismatches: mismatches
      }
    end

    def write_files(report)
      diagnostic_dir = __dir__
      out_dir = File.join(diagnostic_dir, 'out')
      Dir.mkdir(out_dir) unless Dir.exist?(out_dir)

      json_path = File.join(out_dir, 'diagnostic-report.json')
      File.write(json_path, JSON.pretty_generate(report))

      md_path = File.join(diagnostic_dir, 'MIGRATION_DIAGNOSIS.md')
      File.write(md_path, markdown(report))

      { json: json_path, markdown: md_path }
    end

    def outcome_short(result)
      if result[:raised]
        "异常 #{result[:error_class]}: #{result[:error_message]}"
      else
        cors = result[:headers]['access-control-allow-origin']
        marker = if result[:headers]['access-control-allow-methods']
                   "ACAM=#{result[:headers]['access-control-allow-methods']}"
                 elsif cors
                   'ACAO=yes'
                 else
                   '无 CORS 头'
                 end
        "HTTP #{result[:status]}；#{marker}"
      end
    end

    def console(report)
      env = report[:environment]
      lines = []
      lines << '=' * 78
      lines << " Rack::Cors 迁移诊断  Ruby #{env[:ruby]} (#{env[:ruby_engine]}) | " \
               "Rack::Cors #{env[:rack_cors_version]} | Rack #{env[:rack_version]}"
      lines << '=' * 78
      lines << '[主时间线] 同一内存栈 + 同一 RecordingList（按调用序号脚本化 allow/deny/outage）'
      report[:main_timeline].each do |result|
        call_desc = if result[:list_calls_count].zero?
                      'list=0(短路)'
                    else
                      "list=#{result[:list_calls_count]}[#{result[:list_calls].map { |c| c[:planned] }.join(',')}]"
                    end
        app_desc = result[:app_ran] ? 'app=RAN' : 'app=--'
        lines << format('  %-3s %-10s %-42s %-28s %s',
                        result[:id], result[:kind], result[:path],
                        "#{call_desc} #{app_desc}", outcome_short(result))
        lines << "        -> #{label(result[:diagnosis])}"
      end
      lines << ''
      lines << '[静态规则排列 / 组序变换实验]'
      report[:order_lab].each do |result|
        call_desc = result[:list_calls_count].zero? ? 'list=0' : "list=#{result[:list_calls_count]}"
        lines << format('  %-3s %-58s %-10s %s',
                        result[:id], result[:title].length > 56 ? result[:title][0, 56] + '…' : result[:title],
                        call_desc, label(result[:diagnosis]))
      end
      lines << ''
      if report[:expectations_met]
        lines << "[校验] 全部判据与预期一致：#{report[:main_timeline].size + report[:order_lab].size} 个请求/实验全部符合真实机制。"
      else
        lines << '[校验] 存在与预期不符的观察：'
        report[:mismatches].each { |message| lines << "  - #{message}" }
      end
      lines << '[产物] migration_diagnostic/MIGRATION_DIAGNOSIS.md'
      lines << '       migration_diagnostic/out/diagnostic-report.json'
      lines << '=' * 78
      lines.join("\n")
    end

    def markdown(report)
      env = report[:environment]
      design = report[:stack_design]
      lines = []

      lines << '# Rack::Cors 固定来源迁移动态名单 · 可执行迁移诊断'
      lines << ''
      lines << "本报告由 `migration_diagnostic/diagnose.rb` 直接加载仓库内真实实现 " \
               "`lib/rack/cors.rb`（Rack::Cors #{env[:rack_cors_version]}，" \
               "Rack #{env[:rack_version]}，Ruby #{env[:ruby]}）运行生成；" \
               '所有匹配、调用次数、应用运行情况与异常均来自本次内存栈的真实求值，无网络请求。'
      lines << ''
      lines << '**运行方式**'
      lines << ''
      lines << '```sh'
      lines << report[:run_command]
      lines << '```'
      lines << ''

      lines << '## 1. 结论速览'
      lines << ''
      lines << if report[:expectations_met]
                 "本次 #{report[:main_timeline].size} 个主时间线请求 + #{report[:order_lab].size} 个排列/组序实验全部观察到预期判据，诊断器自检通过（退出码 0）。"
               else
                 '**自检发现与预期不符的观察，见 `out/diagnostic-report.json` 的 `mismatches`。**'
               end
      lines << ''
      lines << '| 场景 | 类型 | 请求 | 名单调用（本次切片） | 应用 | 最终结果 | 判据 |'
      lines << '| --- | --- | --- | --- | --- | --- | --- |'
      report[:main_timeline].each do |result|
        calls = result[:list_calls_count].zero? ? '0（静态短路）' :
                result[:list_calls].map { |call| "##{call[:seq]} #{call[:planned]}" }.join('<br>')
        app = result[:app_ran] ? '运行' : '未运行'
        lines << "| #{result[:id]} | #{result[:kind]} | `#{result[:method]} #{result[:path]}`<br>Origin `#{result[:origin]}` | #{calls} | #{app} | #{md_cell(outcome_short(result))} | #{label(result[:diagnosis])} |"
      end
      lines << ''

      lines << '## 2. 四种必须区分的状态（各自的硬证据）'
      lines << ''
      lines << '1. **callback 根本未调用** — `T01`/`T02`：来源 `https://static.confirmed.example` ' \
               '在迁移组 `origins` 中是排在回调之前的字面字符串；`Resources#allow_origin?` 的 ' \
               '`Array#detect` 在字符串精确比较处即返回真值（`lib/rack/cors/resources.rb:42`、' \
               '`lib/rack/cors/resources.rb:48`），回调与名单替身的调用切片为 **0**。' \
               '`T01` 预检返回 200 且带组 A 的 CORS 头（预检按框架语义不调用内层应用，' \
               '`lib/rack/cors.rb:89`）；`T02` 实际 GET 内层应用运行 1 次、返回 200 并回显该来源。' \
               '这就是“已确认无需名单”的既有路线，迁移后必须保留。'
      lines << ''
      lines << '2. **给出明确拒绝** — `T05`/`T06`：非静态来源使字符串比较落空，回调被调用 ' \
               '1 次（全局第 3/4 次访问），替身按次数返回 `false` 并记录 `outcome=deny`；' \
               '迁移组不放行，常备组的两个静态来源也不包含该 Origin，`env["rack.cors"]` ' \
               '记录 `miss_reason=no-origin`（`lib/rack/cors.rb:216`）。`T05` 预检的 HTTP 状态是 200，' \
               '但 CORS 响应头为空（浏览器据此判定预检失败）；`T06` 实际请求**内层应用仍运行**、' \
               '返回 200，但响应没有 `Access-Control-Allow-Origin`，浏览器会拦截跨域读取。'
      lines << ''
      lines << '3. **所依赖的名单短时不可用** — `T09`/`T10`：全局第 7/8 次访问替身脚本为 ' \
               '`outage`，记录调用后抛出 `MigrationDiagnostic::ListUnavailable`（模拟超时/503）。' \
               '异常没有被 Rack::Cors 捕获，直接穿透 `Rack::Cors#call` 被诊断驱动接住：' \
               '`T09` 实际请求**内层应用未运行**、没有状态码与响应；`T10` 预检同样在生成预检响应前穿透。' \
               '调用流水里保留了这两次失败调用的记录（含异常类型与消息）。'
      lines << ''
      lines << '4. **下一组真实生效** — `T07`/`T08`：来源 `https://legacy.partner.example` ' \
               '先进入排在前面的迁移组，回调第 5/6 次访问返回 `false`（明确拒绝），迁移组被跳过；' \
               '随后第二组 `allow` 的字面字符串精确命中该来源、资源 `/legacy/*` 命中。' \
               '响应带有第二组的独有特征：`Access-Control-Allow-Methods: GET`（组 A 是 ' \
               '`GET, POST, OPTIONS`）、**没有** `Access-Control-Allow-Credentials`（组 A 开启），' \
               '预检还回显 `Access-Control-Allow-Headers: x-legacy-token`。`T08` 内层应用运行并返回 200。' \
               '注意一个关键顺序事实：即使请求路径是 `/legacy/*`，`match_resource` 也会先对**每个组**' \
               '执行 `allow_origin?`（`lib/rack/cors.rb:208-209`），所以前组的动态回调照样被调用——' \
               '前组名单故障在原实现里可以拖死后组本可服务的流量（见第 7、8 节实验与结论）。'
      lines << ''
      lines << '恢复证据 `T11`：第 9 次访问脚本回到 `allow`，同一动态来源立即重新命中组 A、应用运行，' \
               '说明故障窗口是短时的、按调用次数脚本可复现“故障→恢复”。'
      lines << ''

      lines << '## 3. 名单替身的全局调用时间线（只记录，不解释）'
      lines << ''
      lines << '`RecordingList` 是一个只记录调用的本地替身：无网络、无额外方法；' \
               '它按自身调用序号执行脚本 `' + report[:stack_design][:list_script_by_call_ordinal].inspect + '`' \
               '（`allow`→true，`deny`→false，`outage`→抛 `ListUnavailable`）。' \
               '下表是主栈全部 9 次回调调用的完整流水，每条都带所属请求 id：'
      lines << ''
      lines << '| # | 所属请求 | Origin | 第 N 次脚本 | 记录结果 | 异常 |'
      lines << '| --- | --- | --- | --- | --- | --- |'
      report[:global_list_call_timeline].each do |call|
        lines << "| #{call[:seq]} | #{call[:request_id]} | `#{call[:origin]}` | #{call[:planned]} | #{call[:outcome]} | #{call[:error_class] || '—'} |"
      end
      lines << ''
      lines << '每个请求在执行前后各取一次 `calls.size`，只用中间切片归因；' \
               '主时间线 11 个请求的切片之和等于流水总数 9，不存在无主调用，也没有任何' \
               '“请求结束后再调一次名单来解释上一请求”的行为。'
      lines << ''

      lines << '## 4. 逐请求证据'
      lines << ''
      report[:main_timeline].each { |result| lines.concat(detail_section(result)) }

      lines << '## 5. 真实匹配顺序（代码级）'
      lines << ''
      lines << '诊断观察到的顺序与仓库实现严格一致：'
      lines << ''
      lines << '1. `Rack::Cors#call` 先把 `HTTP_X_ORIGIN` 兜底到 `HTTP_ORIGIN`，并清洗 `PATH_INFO`（`lib/rack/cors.rb:67`、`lib/rack/cors.rb:69`）。'
      lines << '2. 仅当 `REQUEST_METHOD=OPTIONS` 且带 `Access-Control-Request-Method` 时进入预检分支：路径合法性校验（`lib/rack/cors.rb:82`）→ `process_preflight`（`lib/rack/cors.rb:84`）→ 成功即 `return [200, headers, []]`（`lib/rack/cors.rb:89`），内层应用不执行。'
      lines << '3. 其它请求走 `process_cors`（`lib/rack/cors.rb:91`）→ `match_resource`（`lib/rack/cors.rb:204`）；这一步在 `@app.call`（`lib/rack/cors.rb:102`）**之前**。'
      lines << '4. `match_resource` 按 `allow` 块的声明顺序遍历组（`all_resources`），每组先过 `Resources#allow_origin?`（`lib/rack/cors.rb:208-209`）。每个 `allow` 块就是一个独立来源组。'
      lines << '5. 组内来源按 `origins` 的参数/块声明顺序进入 `@origins`，由 `detect` 取第一个真值并短路（`lib/rack/cors/resources.rb:42`）：`*` 置公开组并直接放行、不调回调（`lib/rack/cors/resources.rb:21-23`、`lib/rack/cors/resources.rb:40`）；带 scheme 的普通字符串原样保留，按 `source == origin` 精确比较（`lib/rack/cors/resources.rb:16-18`、`lib/rack/cors/resources.rb:48`）；裸域名编译为锚定正则（`lib/rack/cors/resources.rb:25`）；Regexp 走 `=~`（`lib/rack/cors/resources.rb:45-46`）；Proc/Lambda 才执行 `origin.call(source, env)`（`lib/rack/cors/resources.rb:43-44`），而 `origins` 的块回调被追加到列表末尾（`lib/rack/cors/resources.rb:28`）。'
      lines << '6. 组的 origin 命中后，才在该组资源中按路径模式与可选 `if:` 查找 Resource（`lib/rack/cors.rb:212`、`lib/rack/cors/resource.rb:43-45`）；找到立即返回，**后面的组不再求值**（`lib/rack/cors.rb:213`）。origin 命中但路径都不匹配 → `no-path`；没有任何组 origin 命中 → `no-origin`（`lib/rack/cors.rb:216`）。'
      lines << '7. 实际请求随后才调用内层应用（`lib/rack/cors.rb:102`），CORS 头与应用头合并（`lib/rack/cors.rb:104-111`）；`Vary: Origin` 只由路径维度的 `resource_for_path` 决定（`lib/rack/cors.rb:100`、`lib/rack/cors.rb:116-124`），与 origin 是否被允许无关——`T06` 被明确拒绝仍带 `vary: Origin` 即是佐证。'
      lines << ''

      lines << '## 6. 正常静态规则的排列变换实验'
      lines << ''
      lines << "除主栈外，诊断用 #{report[:order_lab].size} 个独立内存栈/替身变换静态规则与组的排列，验证顺序本身就是判据："
      lines << ''
      lines << '| 实验 | 排列 | 名单调用 | 应用 | 观察到的赢家/结果 | 判据 |'
      lines << '| --- | --- | --- | --- | --- | --- |'
      report[:order_lab].each do |result|
        calls = result[:list_calls_count].zero? ? '0' : result[:list_calls].map { |c| "##{c[:seq]} #{c[:planned]}" }.join('<br>')
        winner = lab_winner_cell(result)
        lines << "| #{result[:id]} | #{md_cell(result[:title])} | #{calls} | #{result[:app_ran] ? '运行' : '未运行'} | #{md_cell(winner)} | #{label(result[:diagnosis])} |"
      end
      lines << ''
      lines << '要点：'
      lines << ''
      lines << '- **P1 vs P2/P3（组内静态条目与回调的先后）**：同一个字面来源 `' + STATIC_ORIGIN + '`，' \
               '静态字符串放在回调之前时，即使把替身脚本武装成 `outage`，回调也是 0 调用（P1）；' \
               '把回调挪到前面后，同一来源每次都先触发名单（P2 允许则正常），而名单一旦故障，' \
               '异常会直接终止这个“本来有字面规则”的路线、应用不运行（P3）。'
      lines << '- **G1 vs G2（两个 allow 组的先后）**：两个组都能匹配 `/shared/*` 与同一 Origin，' \
               '仅交换 `allow` 块顺序，胜出资源的响应特征就从 `Allow-Methods: GET`（无 credentials）' \
               '变成 `GET, POST` + `Allow-Credentials: true`；且第一组胜出时第二组的哨兵回调 **0 调用**，' \
               '证明跨组也是首匹配短路、后组完全不求值。'
      lines << '- **S1/S2（组内两个互不重叠的精确字符串互换）**：请求 `https://b.example` 在两种排列下都命中，' \
               '说明精确字符串规则对互不重叠的来源是顺序无关的；顺序真正产生可观察差异的场合是' \
               '“静态条目与 Proc/Regexp 重叠”或“多个组/资源同时匹配”。'
      lines << '- **X1 vs X2（跨组故障与组序修复，最关键的上线依据）**：X1 保持主栈顺序（动态组 A 在前、' \
               '静态组 B 在后），对本应由组 B 服务的 `GET /legacy/reports`（Origin `legacy.partner.example`）' \
               '把组 A 的名单回调脚本化为 `outage`——异常穿透、应用未运行，组 B 的静态规则**没有机会接管**；' \
               'X2 仅把两个 `allow` 组的顺序交换（全静态组 B 前置），同一故障武装的动态组对该请求 **0 调用**，' \
               '请求由组 B 正常返回 200 与 `GET` 特征头、应用运行。这用一次真实求值证明：' \
               '“把已确认的静态组放在动态组之前”本身就是名单故障的隔离手段。'
      lines << ''

      lines << '## 7. 原实现中会直接终止请求的故障'
      lines << ''
      lines << 'Rack::Cors 3.0.0 在来源匹配路径上**没有任何 `rescue`**。迁移引入的动态名单回调是普通 Proc，' \
               '它在 `Resources#allow_origin?` 内被同步调用（`lib/rack/cors/resources.rb:44`）。' \
               '因此名单客户端的任何异常（超时、连接拒绝、503 解析失败、JSON 错误等）都会沿' \
               ' `origin.call` → `Array#detect` → `match_resource`（`lib/rack/cors.rb:209`）→ ' \
               '`process_cors`/`process_preflight` → `Rack::Cors#call` 直接向上传播：'
      lines << ''
      lines << '- **实际请求**：CORS 处理位于内层应用调用之前（`lib/rack/cors.rb:91` 对比 `lib/rack/cors.rb:102`），' \
               '异常逃逸时 `@app.call` 不会执行——本诊断 `T09` 实测 `app_ran=false`、驱动只拿到异常。' \
               '在真实部署中该异常交给 Rack 服务器/错误中间件（Puma、`Rack::ShowExceptions`、Rails 错误页等）' \
               '转成 500，且不会写出任何 CORS 头。'
      lines << '- **预检请求**：异常发生在 `process_preflight`（`lib/rack/cors.rb:84`）与成功返回 ' \
               '`[200, headers, []]`（`lib/rack/cors.rb:89`）之间，同样直接穿透（`T10` 实测）；' \
               '浏览器表现为预检网络错误/失败。预检本来就不调用内层应用，所以“应用没运行”在预检上是框架常态，' \
               '真正的终止证据是**没有 200 预检响应、异常到达栈外**。'
      lines << '- **与“明确拒绝”的本质区别**：回调返回 `false`/`nil` 是合法的不匹配，`detect` 会继续尝试' \
               '同组后续来源、`match_resource` 会继续后续组，请求完整收尾（`T05`–`T08`）。' \
               '只有**抛出异常**才是原实现下的直接终止。同类风险点还包括资源的 `if:` 过程' \
               '（`lib/rack/cors/resource.rb:44`）与响应头构造过程，但本次迁移的主要风险面是名单回调。'
      lines << '- **爆炸半径会跨组**：由于每组的 origin 检查先于该组路径匹配（`lib/rack/cors.rb:208-212`），' \
               '排在前面的动态组即使只声明 `/api/*`，对 `/legacy/*` 流量也会调用其名单回调（`T07`/`T08`）；' \
               '裸异常会让后组的静态可用规则一起失效——`X1` 实测复现（后组未接管、应用未运行），' \
               '而 `X2` 把静态组前置后同一故障被短路隔离。'
      lines << ''

      lines << '## 8. 部署与迁移建议（按真实判据给上线依据）'
      lines << ''
      lines << '| 路线 | 诊断证据 | 上线结论 |'
      lines << '| --- | --- | --- |'
      lines << "| 已确认许可来源，字面字符串置于回调之前 | `T01`/`T02`、`P1`：回调 0 调用，预检+实际请求均通过，应用运行 | **可立即上线并长期保留为保底通道**；不依赖名单服务可用性 |"
      lines << "| 动态名单允许的来源 | `T03`/`T04`/`T11`、`P2`：回调按次返回 allow 时组 A 真实命中 | **可灰度上线**，但回调必须带超时、短 TTL 缓存/最近成功快照、熔断与明确的故障策略 |"
      lines << "| 名单明确拒绝的来源 | `T05`/`T06`：deny 记录 + `no-origin`，实际请求仍到应用但无 CORS 头 | 拒绝行为正确；这些来源**不应**获得许可，运营需在名单侧维护准确条目 |"
      lines << "| 拒绝后由常备静态组接管的合作方 | `T07`/`T08`、`G1`/`G2`、`X2`：组 B 特征头与应用运行均证实；静态组前置后还能隔离前组名单故障 | 常备组可独立上线；**建议把该静态 `allow` 组移到动态组之前**（X2 已验证隔离效果），使其完全不经过名单 |"
      lines << "| 名单短时不可用且回调裸抛 | `T09`/`T10`、`P3`、`X1`：异常穿透、实际请求应用不运行，连后组静态流量也被拖死 | **加固前禁止把动态路线切全量**；运营需先把许可来源以静态配置或本地缓存快照形式落地（“提供许可来源”），或在回调内兜底 |"
      lines << ''
      lines << '具体措施：'
      lines << ''
      lines << '1. **顺序即韧性**：配置排列采用“稳定静态组在前 → 迁移组内确认字符串在前 → 动态回调最后”。' \
               '本诊断的主栈顺序是迁移组在前（用于暴露真实调用面与 X1 跨组爆炸）；生产配置建议把组 B 这类全静态组前置' \
               '（X2 已验证），让其来源在组遍历/`detect` 中直接短路，名单故障无法触及它们。'
      lines << ''
      lines << '2. **把外部依赖关进回调内部**（不改动 Rack::Cors 公开接口，现有 `Rack::Cors.new { allow { origins …; resource … } }` 用法不变）：'
      lines << ''
      lines << '```ruby'
      lines << 'origins('
      lines << "  'https://static.confirmed.example',          # 已确认路线：永远先匹配，零名单调用"
      lines << '  ->(origin, env) { OriginListService.allowed?(origin) }'
      lines << ')'
      lines << '# OriginListService.allowed? 内部应具备：'
      lines << '#  - 超时（建议 200–500ms）与有限重试；'
      lines << '#  - 短 TTL 缓存 + 最近一次成功快照（stale-while-revalidate）；'
      lines << '#  - 熔断/降级；故障时按安全策略返回 false（fail-closed，交给后续静态组或拒绝）'
      lines << '#    或仅对缓存中确认过的来源返回 true（fail-open with snapshot）；'
      lines << '#  - 任何异常都不得逃出该 Proc（逃出即复刻 T09/T10 的直接终止）。'
      lines << '```'
      lines << ''
      lines << '3. **迁移节奏**：先双组并存（本诊断形态），让名单客户端以 shadow/只记录模式运行一段时间，' \
               '比对“名单决策 vs 现有静态清单”的差异；再把动态回调接为真实判据并灰度；保留一键回滚到' \
               '纯静态 `origins` 列表的发布。注意预检结果受 `max_age`（默认 7200 秒，`lib/rack/cors/resource.rb:17`）' \
               '缓存，收紧/放开来源后需等待缓存窗口或显式调整 `max_age`。'
      lines << ''
      lines << '4. **可观测与门禁**：对每次回调记录请求 id、Origin、调用序号、耗时、allow/deny/error；' \
               '对错误率与超时告警。把本诊断作为 CI/发布门禁：' \
               '`.feedback/bundle-env exec ruby migration_diagnostic/diagnose.rb`（自检不符时退出码 1），' \
               '并运行 `test/unit/migration_diagnostic_test.rb` 固化四种判据与顺序语义。'
      lines << ''
      lines << '5. **运营上线判据一句话**：能在时间线里看到“0 调用且通过”的静态路线即可上线兜底；' \
               '依赖名单的路线必须先在 `T09/T10` 类故障演练中证明异常被回调内消化（请求变为可观察的' \
               '拒绝或缓存允许，而不是栈外异常）；仍只靠实时名单、没有静态/快照许可来源的策略，' \
               '在名单短时不可用期间不具备上线条件。'
      lines << ''

      lines << '## 9. 方法学与边界声明'
      lines << ''
      lines << '- 同一内存 Rack 栈：`T01`–`T11` 全部通过 `Rack::MockRequest.env_for` + 直接 `Rack::Cors#call` ' \
               '执行同一个中间件实例，无端口绑定、无外部服务；名单替身是 `RecordingList`，仅记录并按调用序号脚本化。'
      lines << '- 归因方式：每个请求记录调用前后的 `calls.size`，证据取边界切片；全局流水与切片之和闭合。' \
               '诊断过程中不存在为解释上一请求而发起的额外名单调用；`RecordingList#check` 只由 ' \
               'Rack::Cors 在 `stack.call` 内调用。'
      lines << '- 排列实验（P/G/S/X）使用独立栈与独立替身，各自构成完整请求时间线，不与主栈互相借调调用记录。'
      lines << '- 本诊断只使用仓库当前实现（Rack::Cors 3.0.0，工作区 `lib/`），未修改库代码；' \
               '结论可由 `test/unit/migration_diagnostic_test.rb` 重复验证。'
      lines << ''
      lines << '## 10. 产物'
      lines << ''
      lines << '- 本报告：`migration_diagnostic/MIGRATION_DIAGNOSIS.md`（由脚本按本次运行重新生成）'
      lines << '- 机器可读证据：`migration_diagnostic/out/diagnostic-report.json`'
      lines << '- 诊断器：`migration_diagnostic/diagnostic.rb`、入口 `migration_diagnostic/diagnose.rb`'
      lines << '- 回归测试：`test/unit/migration_diagnostic_test.rb`'
      lines << ''
      lines << '---'
      lines << '*生成时间锚点：任务运行日期 2026-12-03；报告内容以脚本实际输出的 JSON 为准。*'
      lines.join("\n")
    end

    def detail_section(result)
      headers = result[:headers] || {}
      out = []
      out << "### #{result[:id]} — #{result[:title]}"
      out << ''
      request_desc = "`#{result[:method]} #{result[:path]}`，Origin `#{result[:origin]}`"
      request_headers = result[:request_headers] || {}
      if request_headers.any?
        extras = request_headers.map { |key, value| "`#{key}`: `#{value}`" }.join('，')
        request_desc << "；请求头 #{extras}"
      end
      out << "- 请求：#{request_desc}"
      out << "- 判据：**#{label(result[:diagnosis])}**"

      if result[:list_calls_count].zero?
        out << '- 名单调用（本请求切片）：**0 次** —— 命中排在回调之前的字面来源，`detect` 短路，回调未运行。'
      else
        out << '- 名单调用（本请求切片）：'
        result[:list_calls].each do |call|
          out << "  - 全局第 #{call[:seq]} 次：Origin `#{call[:origin]}` → 脚本 `#{call[:planned]}` → 记录 `#{call[:outcome]}`" \
                 "#{call[:error_class] ? "；#{call[:error_class]}: #{call[:error_message]}" : ''}"
        end
      end

      cors = result[:cors]
      if cors
        out << "- Rack::Cors Result：preflight=#{cors[:preflight] ? 'true' : 'false'}，hit=#{cors[:hit] ? 'true' : 'false'}" \
               "#{cors[:miss_reason] ? "，miss_reason=`#{cors[:miss_reason]}`" : ''}（env `rack.cors`）"
      end
      out << "- 内层应用：**#{result[:app_ran] ? '已运行' : '未运行'}**#{result[:app_invocations].any? ? "（ledger: #{result[:app_invocations].inspect}）" : ''}"

      if result[:raised]
        out << '- 最终结果：**异常穿透，无 HTTP 响应**'
        out << ''
        out << '```'
        out << "#{result[:error_class]}: #{result[:error_message]}"
        result[:backtrace]&.first(5)&.each { |frame| out << frame }
        out << '```'
      else
        out << "- 最终响应：**HTTP #{result[:status]}**"
        relevant = headers.slice('access-control-allow-origin', 'access-control-allow-methods',
                                 'access-control-allow-headers', 'access-control-allow-credentials',
                                 'access-control-max-age', 'vary', 'content-type', 'x-diagnostic-app-ran')
        if relevant.any?
          out << ''
          out << '```text'
          relevant.each { |key, value| out << "#{key}: #{value}" }
          out << '```'
        end
        out << "- 响应体摘录：`#{result[:body].to_s[0, 120]}`" if result[:body] && !result[:body].empty?
      end
      out << ''
      out
    end

    def lab_winner_cell(result)
      headers = result[:headers]
      if result[:raised]
        "异常 #{result[:error_class]}"
      elsif result[:id] == 'P1'
        "200；ACAO=#{headers['access-control-allow-origin']}；名单 0 调用"
      elsif result[:id] == 'P2'
        "200；ACAO=#{headers['access-control-allow-origin']}；回调 1 次 allow"
      elsif result[:id] == 'P3'
        "异常终止；应用未运行"
      elsif result[:id] == 'G1'
        "200；ACAM=#{headers['access-control-allow-methods']}；无 credentials；后组哨兵 0 调用"
      elsif result[:id] == 'G2'
        "200；ACAM=#{headers['access-control-allow-methods']}；credentials=#{headers['access-control-allow-credentials']}；哨兵 1 调用"
      elsif result[:id].start_with?('S')
        "200；ACAO=#{headers['access-control-allow-origin']}"
      elsif result[:id] == 'X1'
        "异常 #{result[:error_class]}；后组 /legacy 未接管；应用未运行"
      elsif result[:id] == 'X2'
        "200；ACAO=#{headers['access-control-allow-origin']}；ACAM=GET；故障名单 0 调用"
      else
        outcome_short(result)
      end
    end

    def md_cell(text)
      text.to_s.gsub('|', '\\|').gsub("\n", '<br>')
    end
  end
end
