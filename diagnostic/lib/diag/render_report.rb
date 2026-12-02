# frozen_string_literal: true

require "json"
require "fileutils"
require_relative "scenarios"

# Aggregates reports/<scenario>.json into reports/DIAGNOSTIC_REPORT.md, the
# human-readable deployment diagnosis with the switching evidence.

DIAG_ROOT = File.expand_path("../..", __dir__)
REPORTS_DIR = File.join(DIAG_ROOT, "reports")
SCENARIO_ORDER = %w[auto host_adjust reload_duplicate].freeze
SCENARIO_LABEL = {
  "auto" => "方案一 · 默认自动登记",
  "host_adjust" => "方案二 · 宿主显式调整",
  "reload_duplicate" => "方案三 · 重载后重复登记"
}.freeze

def load_scenario(id)
  path = File.join(REPORTS_DIR, "#{id}.json")
  return nil unless File.exist?(path)
  JSON.parse(File.read(path))
end

def esc(text)
  text.to_s.gsub("|", "\\|").gsub("\n", " ")
end

def rs_source_tag(entry)
  return "" unless entry["name"] == "RequestStore::Middleware" && entry["source"]
  s = entry["source"]
  gen = s["generation"] ? "/g#{s["generation"]}" : ""
  "`#{s["source"]}/#{s["stage"]}#{gen}` (#{s["reg_id"]}, #{s["method"]}#{s["target"] ? " #{s["target"].split("::").last}" : ""})"
end

def stack_table(r)
  lines = []
  lines << "| # | 中间件（栈中类名） | 登记来源（同名条目归因） |"
  lines << "|---|---|---|"
  r["final_stack"].each do |e|
    name = "`#{e["name"]}`"
    if e["name"] == "RequestStore::Middleware"
      tag = rs_source_tag(e)
      name = "**`#{e["name"]}`**"
    elsif e["name"] == "Host::RequestStateReader"
      tag = "宿主定制中间件（固定层：`insert_before ActionDispatch::ShowExceptions`）"
    else
      tag = "Rails 默认栈"
    end
    lines << "| #{e["position"]} | #{name} | #{tag} |"
  end
  lines.join("\n")
end

def registration_table(r)
  lines = []
  lines << "| 台账 | 阶段/来源 | 登记调用 | 调用点（客观回溯） |"
  lines << "|---|---|---|---|"
  r["registration_ledger"].each do |reg|
    caller = reg["caller"] || {}
    file = caller["file"].to_s.sub(DIAG_ROOT + "/", "diagnostic/").sub(/.*\/gems\//, "gems/")
    loc = "#{File.basename(file)}:#{caller["line"]}"
    gen = reg["generation"] ? " gen=#{reg["generation"]}" : ""
    stage = "#{reg["source"]}/#{reg["stage"]}#{gen}"
    args = reg["args"].map { |a| a.to_s.sub("ActionDispatch::", "AD::") }.join(", ")
    lines << "| #{reg["reg_id"]} | `#{stage}` | `#{reg["method"]}(#{esc(args)})` | `#{esc(loc)}` |"
  end
  lines.join("\n")
end

def request_section(r, req)
  lines = []
  lines << "##### 请求：#{req["label"]} `#{req["path"]}` → HTTP #{req["status"]}（#{req["duration_ms"]}ms）"
  lines << ""
  lines << "响应体（节选）："
  lines << "```text"
  req["response_body"].to_s.lines.first(12).each { |l| lines << l.chomp }
  lines << "```"
  lines << ""
  lines << "RequestStore 各次调用的**运行时进入顺序**（实例已关联到栈位置与登记来源）："
  lines << ""
  if req["rs_calls"].empty?
    lines << "（无 RequestStore 调用记录）"
  else
    lines << "| 进入次序 | 栈位置 | 实例 | 来源/阶段 | 结果 | 进入时 active/marker | 离开/异常展开后 |"
    lines << "|---|---|---|---|---|---|---|"
    req["rs_calls"].sort_by { |c| c["rs_order_within_request"] }.each do |c|
      s = c["source"] || {}
      gen = s["generation"] ? "/g#{s["generation"]}" : ""
      source = "#{s["source"]}/#{s["stage"]}#{gen}"
      after =
        if c["outcome"] == "raised"
          "原中间件 ensure 已 cleanup：active=#{c["state_after_original_ensure_active"]}，marker=#{c["state_after_original_ensure_marker"].inspect}"
        else
          "call 返回（BodyProxy 关闭前）：active=#{c["exit_active_before_body_close"]}，marker=#{c["exit_marker_before_body_close"].inspect}"
        end
      lines << "| ##{c["rs_order_within_request"]} | #{c["position"]} | `#{c["instance_id"]}` | `#{source}` | #{c["outcome"]}#{c["error_class"] ? " (#{c["error_class"]})" : ""} | active=#{c["enter_active"]}，marker=#{c["enter_marker"].inspect} | #{esc(after)} |"
    end
  end
  lines << ""
  reader_events = req["events"].select { |e| e["layer"] == "host.custom_request_state_reader" }
  if reader_events.any?
    lines << "定制中间件 `Host::RequestStateReader`（位于 ShowExceptions 外侧）实际读到："
    reader_events.each do |ev|
      lines << "- `#{ev["point"]}`：`RequestStore.active?=#{ev["rs_active"]}`，`RequestStore[:diag_marker]=#{ev["marker"].inspect}`"
    end
    lines << ""
  end
  error_read = req["events"].find { |e| e["layer"] == "host.errors_controller" }
  if error_read
    lines << "**宿主错误页 `Host::ErrorsController#internal_error` 实际读取结果：**"
    lines << "- 异常：`#{error_read["exception_class"]}`（原始路径 `#{error_read["original_path"]}`）"
    lines << "- `RequestStore.active? = #{error_read["active"]}`"
    lines << "- `RequestStore[:diag_marker] = #{error_read["marker"].inspect}`"
    verdict = error_read["marker"].is_a?(String) && error_read["marker"].start_with?("failure-")
    lines << "- 判定：#{verdict ? "错误页位于仍包裹本次分发的 RequestStore 帧内，**可以读到**控制器写入的请求状态 ✅" : "错误页进入前，内侧 RequestStore 已在异常展开时 cleanup，**读不到**控制器状态（空哈希/active=false）❌"}"
    lines << ""
  end
  lines
end

def checks_table(r)
  lines = ["| 自动核对项 | 结果 | 细节 |", "|---|---|---|"]
  r["checks"]["items"].each do |c|
    lines << "| `#{c["id"]}` | #{c["passed"] ? "PASS" : "FAIL"} | #{esc(c["detail"] || "")} |"
  end
  lines.join("\n")
end

def summary_row(r)
  rs = r["final_stack"].select { |e| e["name"] == "RequestStore::Middleware" }
  sources = rs.map { |e| e["source"] }.compact.map { |s| "#{s["source"]}#{s["generation"] ? " g#{s["generation"]}" : ""}" }
  failure = r["requests"]&.find { |q| q["label"] == "failure" }
  er = r["checks"]&.dig("error_page_read")
  order = failure ? failure["rs_calls"].sort_by { |c| c["rs_order_within_request"] }.map { |c| "pos#{c["position"]}:#{c["source"]&.dig("source")}#{c["source"]&.dig("generation") ? "/g#{c["source"]["generation"]}" : ""}" }.join(" → ") : "-"
  read = er ? (er["marker"].nil? ? "marker=nil, active=false（读不到）" : "marker=#{er["marker"]}, active=true（读得到）") : "无错误页证据"
  status = r["checks"]&.dig("all_passed") ? "全部 PASS" : "存在 FAIL"
  [SCENARIO_LABEL[r["scenario_id"]], rs.size.to_s, sources.join("、"), order, read, status]
end

reports = SCENARIO_ORDER.map { |id| load_scenario(id) }.compact

out = []
out << "# RequestStore × Rails 中间件登记部署诊断报告"
out << ""
out << "- 生成时间：#{Time.now.utc.iso8601}"
env = reports.first&.dig("environment") || {}
out << "- 运行环境：Ruby #{env["ruby"]}（#{env["ruby_platform"]}）、Rails #{env["rails"]}、Rack #{env["rack"]}、RequestStore #{env["request_store"]}（直接加载仓库 `lib/` 检出）"
out << "- 复跑命令：`diagnostic/run.sh`（离线，使用 `diagnostic/vendor/cache` 与 `diagnostic/bundle-env`）"
out << "- 证据文件：`diagnostic/reports/<scenario>.json`（机读）、`diagnostic/reports/<scenario>.log`（逐方案控制台）"
out << ""
out << "## 一、切换依据速览"
out << ""
out << "| 启动方案 | RS 条目数 | 各次登记来源 | 失败请求运行时进入顺序（栈位置:来源） | 宿主错误页实际读取 | 核对 |"
out << "|---|---|---|---|---|---|"
reports.each do |r|
  row = summary_row(r)
  out << "| #{row[0]} | #{row[1]} | #{esc(row[2])} | #{esc(row[3])} | #{esc(row[4])} | #{row[5]} |"
end
out << ""
out << "三个方案每个都只发两个请求：`GET /diag/ok`（正常）与 `GET /diag/fail`（控制器写标记后抛 `Host::DeliberateFailure`，由 `config.exceptions_app = routes` 的宿主错误页 `Host::ErrorsController#internal_error` 处理为 500）。"
out << ""
out << "## 二、核对到的 Rails / RequestStore 机制"
out << ""
ri = reports.first&.dig("railtie_insertion") || {}
out << "1. **Railtie 插入条件**：`#{ri["railtie_file"]}` 的 initializer `#{ri["initializer_name"]}` 中，条件为 `ActionDispatch.const_defined?(:RequestId)`；本环境 `=#{ri["condition_request_id_defined"]}`，故执行 **#{ri["condition_branch_taken"]}**（否则回退 `insert_after Rack::MethodOverride`）。Railtie 已注册进 `Rails::Railtie.subclasses`：#{ri["railie_registered"]}；并注册了 `ActiveSupport::Reloader.to_complete { RequestStore.clear! }`（`respond_to?(:to_complete)=#{ri["reloader_complete_hook"]}`）。"
out << "2. **Rails 构造 Rack 栈的过程**（Rails #{env["rails"]} 源码核对）：`config.middleware` 是 `Rails::Configuration::MiddlewareStackProxy` 命令记录器——宿主 `config` 块与 Railtie initializer 对 `use/insert_before/insert_after/...` 的调用只记录为操作；Finisher 的 `:build_middleware_stack` initializer 在 `initialize!` 末尾调用 `app`，`Rails::Engine#app` 用 `Rails::Application::DefaultMiddlewareStack` 先建默认栈（含 `ActionDispatch::RequestId`、`ActionDispatch::ShowExceptions` 等固定顺序），再把 proxy 操作按记录顺序 `merge_into` 回放为真实 `ActionDispatch::MiddlewareStack` 条目，最后 `build(endpoint)` 反向 inject 成 Rack 链。"
out << "3. **顺序语义**：`MiddlewareStack` 数组下标 0 是最外层；`insert_after(target)` 在回放时按类名解析目标当前下标并插入其后；`build` 以 `middlewares.freeze.reverse.inject(app) { |a,e| e.build(a) }` 构造，故**数组顺序就是运行时进入顺序**。Rails 不对同名中间件去重（`delete` 才按类名 `reject!` 全部删除），所以同一类名可在一份栈中出现多条、各自是独立实例。"
out << "4. **来源区分方法**：诊断在 proxy 方法上装只记录的回溯钩子（捕获真实调用方文件:行），在 `MiddlewareStack#build_middleware`/`Middleware#build` 上建立“登记记录 ↔ 栈条目 ↔ 运行时实例 object_id”的台账连接；再对仓库真实的 `RequestStore::Middleware#call` 做别名观测（原样委托、不改返回值）。栈中除宿主自己的 `Host::RequestStateReader` 外没有任何诊断探针成员（自动核对 `observation_probes_not_in_stack`），业务栈不被改动。"
out << "5. **状态生命周期**：`RequestStore::Middleware#call` 先 `begin!`，内层正常返回时把 `clear!` 放进 `Rack::BodyProxy` 收尾；若 `@app.call` 抛错，其 `ensure` 立即 `end!; clear!`（`clear!` 把 `Thread.current[:request_store]` 替换为空哈希）。`ActionDispatch::ShowExceptions` 捕获异常后把 `PATH_INFO` 改写为 `/500` 并调用 `config.exceptions_app`（本诊断=宿主路由→`ErrorsController`），该调用发生在 ShowExceptions 自身的栈层位置。"
out << ""
out << "## 三、分方案证据"
reports.each do |r|
  out << ""
  out << "### #{SCENARIO_LABEL[r["scenario_id"]]}"
  out << ""
  out << "> 启动配置：#{r["scenario_startup"]}"
  if r["reload"] && r["reload"]["performed"]
    out << ">"
    out << "> 重载阶段执行了真实 `#{r["reload"]["reloader_class"] || "ActiveSupport::Reloader"}.reload!` 周期；重载期间观测到 RequestStore `clear!` 回调 #{r["reload"]["clear_callbacks_observed_during_reload"]} 次（即 Railtie 注册的 `to_complete` 清理钩子）。"
  end
  out << ""
  out << "#### 登记台账（不同阶段的登记均可区分）"
  out << ""
  out << registration_table(r)
  out << ""
  out << "#### 最终生效的登记位置（外层 → 内层）"
  out << ""
  out << stack_table(r)
  out << ""
  r["requests"].each { |req| out.concat(request_section(r, req)) }
  out << "#### 自动核对"
  out << ""
  out << checks_table(r)
  out << ""
  out << "**切换依据**：#{Diag::SCENARIOS[r["scenario_id"]] ? Diag::SCENARIOS[r["scenario_id"]][:switching_basis] : ""}"
end

out << ""
out << "## 四、结论：顺序由哪项登记决定、定制中间件在哪一层能读状态"
out << ""
out << "- **调用顺序的实际决定者**：不是“类名”也不是登记的先后名义，而是“proxy 操作在默认栈上回放后形成的最终条目位置”。Railtie 的 `insert_after ActionDispatch::RequestId` 把它固定在 RequestId 之后（ShowExceptions 之外）；宿主的 `use` 把条目放到栈尾（ShowExceptions 之内、紧贴 Routes 端点）。当两项登记共存时，两条 `RequestStore::Middleware` 都会按各自位置进入——运行时台账用实例 object_id 把每次调用回溯到具体登记（`railtie@boot` / `host@boot` / `host@reload`），即使打印出的类名完全相同。"
out << "- **宿主登记保留其位置**：诊断不移动、不去重任何条目；宿主声明 `use`（栈尾）或 `insert_before ShowExceptions`（错误处理器外侧）都会在最终栈表与运行时顺序中原样呈现。"
out << "- **定制中间件可读状态的层**：任何位于某个 RequestStore 条目**内侧**的中间件，在该 RS `begin!` 之后即可看到 `active?=true`；控制器写入的 `RequestStore.store[:diag_marker]` 在调用返回路上对内层/同线程中间件可见。`Host::RequestStateReader` 固定在 ShowExceptions 外侧：正常请求的 exit 能读到控制器标记；失败请求时，若 ShowExceptions 内侧（栈尾）存在宿主自己的 RS，其异常展开 `ensure` 会先清空 store，reader 的 exit 与随后的宿主错误页都只能读到空状态。"
out << "- **错误页读取的切换条件**：方案一（仅 Railtie，RS 在 RequestId 后、ShowExceptions 外）错误页读到 `failure-*` 且 `active=true`；方案二（宿主栈尾 `use` 与 Railtie 共存）与方案三（重载再增一条栈尾登记）中，最内层宿主 RS 在异常展开时先 cleanup，错误页读到 `marker=nil, active=false`。因此部署切换时，若希望宿主错误页（以及 ShowExceptions 内侧各层）读到请求状态，RequestStore 登记必须位于 `ActionDispatch::ShowExceptions` 外侧（Railtie 默认位置即满足），或避免在 ShowExceptions 内侧再放会在异常路径 cleanup 的重复 RS。"
out << "- **重复登记的处置提示**：同一进程/栈内多条同名 RS 不会被 Rails 合并；每条都有独立 `begin!/clear!` 生命周期，内层条目的 cleanup 会替换共享线程哈希，影响外层帧与错误页。重载/重放登记后应通过本诊断的台账确认条目数与来源，必要时在宿主侧去掉重复的显式登记或改用单一登记来源。"
out << ""
out << "## 五、复跑与产物"
out << ""
out << "```sh"
out << "# 一键复跑三个方案（离线；首次会用 diagnostic/vendor/cache 安装到 diagnostic/vendor/bundle）"
out << "./diagnostic/run.sh"
out << ""
out << "# 只跑单个方案并查看控制台证据"
out << "./diagnostic/bundle-env exec ruby diagnostic/lib/diag/run_scenario.rb --scenario=host_adjust"
out << "```"
out << ""
out << "- `diagnostic/run.sh`：依次运行 `auto` / `host_adjust` / `reload_duplicate`，生成 JSON、日志与本报告。"
out << "- `diagnostic/lib/diag/`：台账与探针（`trace.rb`、`instrument.rb`）、宿主应用（`lib/host/`）、运行器与报告渲染器。"
out << "- `diagnostic/config/routes.rb`：宿主路由与错误页入口；`diagnostic/config.ru`：可选 rackup 入口。"
out << ""

File.write(File.join(REPORTS_DIR, "DIAGNOSTIC_REPORT.md"), out.join("\n"))
$stdout.puts "Wrote #{File.join(REPORTS_DIR, "DIAGNOSTIC_REPORT.md")} (#{out.size} sections lines)"

failed = reports.select { |r| r["checks"].nil? || r["fatal_error"] || !r["checks"]["all_passed"] }
if failed.any?
  $stderr.puts "Report generated but #{failed.size} scenario(s) have failing checks: #{failed.map { |r| r["scenario_id"] }.join(", ")}"
  exit 1
end
