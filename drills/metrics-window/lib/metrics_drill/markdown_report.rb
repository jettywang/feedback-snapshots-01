# frozen_string_literal: true

module MetricsDrill
  # Renders the on-call runbook report from the structured drill result.
  class MarkdownReport
    W0 = "2026-12-04T03:04:00Z"
    W1 = "2026-12-04T03:05:00Z"

    def self.build(report)
      new(report).build
    end

    def initialize(report)
      @report = report
      @scenarios = report["scenarios"]
    end

    def build
      lines = []
      lines << "# Sidekiq 分钟指标窗口故障演练报告"
      lines << ""
      lines << "- 生成时间（UTC）：#{@report["generated_at"]}"
      lines << "- 演练代码：仓库真实指标实现 `lib/sidekiq/metrics/tracking.rb`、`lib/sidekiq/metrics/shared.rb`、`lib/sidekiq/metrics/query.rb`"
      lines << "- 时钟：`MetricsDrill::ControlledClock`（墙钟 + 单调时钟均可控，无 sleep、无网络）"
      lines << "- Redis：`MetricsDrill::RecordingRedis` 记录型替身（内存 hash + u16 BITFIELD，全命令日志，可脚本化两类故障）"
      lines << "- 复现：`ruby drills/metrics-window/bin/run_drill.rb`（断言全部通过时退出码 0）"
      lines << ""
      lines << "## 1. 故障时间线（固定 UTC 2026-12-04）"
      lines << ""
      lines << "| 时刻 | 窗口 | 事件 |"
      lines << "| --- | --- | --- |"
      @report["timeline"].each do |item|
        lines << "| `#{item["at"][11, 8]}` | #{item["window"]} | #{item["event"]} |"
      end
      lines << ""
      lines << "跨分钟作业 `Drill::CrossBoundary` 在 `03:04:50`（W0）开始、`03:05:12`（W1）结束，实测耗时 280ms；" \
               "旧窗口 W0 的刷新在 `03:04:59` 与该作业并发触发（演练中在作业块内交错执行，等价于 Sidekiq beat 线程的 `flush`），" \
               "恰好命中一次回执故障。"
      lines << ""
      lines << "## 2. 窗口归属与键格式（真实代码行为）"
      lines << ""
      lines << "- 指标在作业结束时累计进 `ExecutionTracker` 内存（`ms` 耗时合计、`p` 处理数、`f` 失败数、26 桶直方图），" \
               "**窗口键在 `flush(time)` 时按刷新时刻生成**，与作业开始时刻无关。因此跨分钟作业的耗时归入刷新所在的分钟窗口 W1。"
      lines << "- 分钟统计键：`j|%y%m%d|%-H:%M`，W0=`j|261204|3:04`，W1=`j|261204|3:05`；字段为 `<Klass>|ms`、`<Klass>|p`、`<Klass>|f`。"
      lines << "- 直方图键：`h|<Klass>-<日>-<时>:<分>`（日/时/分均去前导零），W0=`h|Drill::OldWindowOk-4-3:4`，W1=`h|Drill::CrossBoundary-4-3:5`。"
      lines << "- 10 分钟粗桶 `j|261204|3:0` 由 W0、W1 两次刷新**累加**写入（`HINCRBY`），无法区分这两个相邻分钟；辨认分钟必须看上面的分钟键和直方图键。"
      lines << "- 失败作业只增加 `f`（以及 `ensure` 里的 `p`），**不记录耗时和直方图**（`track` 仅在成功路径调用 `track_time`）；成功数 = `p - f`，平均成功耗时 = `ms / (p - f)`。"
      lines << "- `flush` 先 `reset` 清空内存计数器，再写 Redis。刷新失败后 tracker 不会自动重发；是否丢数据取决于故障发生在写入前还是回执阶段。"
      lines << ""
      lines << scenario_section("not_accepted", "场景 A：存储尚未接受（写入前失败）")
      lines << scenario_section("ack_lost", "场景 B：已经接受但回执丢失（写入后丢回执）")
      lines << comparison_section
      lines << conclusions_section
      lines << artifacts_section
      lines << ""
      lines << "## 8. 自检结果"
      lines << ""
      lines << "| 断言 | 结果 | 明细 |"
      lines << "| --- | --- | --- |"
      @report["checks"].each do |check|
        lines << "| `#{check["name"]}` | #{check["ok"] ? "PASS" : "FAIL"} | #{check["detail"]} |"
      end
      lines << ""
      lines << "全部通过：**#{@report["checks"].all? { |c| c["ok"] } ? "是" : "否"}**（#{@report["checks"].count { |c| c["ok"] }}/#{@report["checks"].size}）。"
      lines << ""
      lines.join("\n")
    end

    def scenario_section(mode, title)
      scenario = @scenarios[mode]
      out = []
      out << "## #{mode == "not_accepted" ? "3" : "4"}. #{title}"
      out << ""
      out << "- 故障脚本：#{scenario["fault_description"]}"
      refresh = scenario["refreshes"].first
      out << "- W0 刷新结果：`#{refresh["outcome"]}`"
      out << "- 错误：`#{refresh["error_class"]}` — #{refresh["error_message"]}" if refresh["error_class"]
      out << "- W1 刷新结果：`#{scenario["refreshes"].last["outcome"]}`（写入 #{scenario["refreshes"].last["flushed_metric_pairs"]} 个键值对）"
      out << "- 恢复动作：#{scenario["recovery_steps"].first["action"]} — #{scenario["recovery_steps"].first["reason"]}"
      out << ""
      out << "### 窗口对照（数字全部来自真实 `Sidekiq::Metrics::Query` 读回）"
      out << ""
      out << window_table(scenario["window_table"]["incident"], "故障后即时读回")
      out << ""
      out << window_table(scenario["window_table"]["recovery"], "恢复后读回")
      out << ""
      out << "证据文件：`scenario-#{mode}/commands.jsonl`（实际下发命令与每条 applied/reply/error）、" \
             "`scenario-#{mode}/redis-store-after-w0-fault.json`（旧窗口故障刚结束时的存储快照）、" \
             "`scenario-#{mode}/redis-store.json`（恢复后最终存储快照）、" \
             "`scenario-#{mode}/query-incident.json` 与 `query-recovery.json`（查询读回）、" \
             "`scenario-#{mode}/job-ledger.json`（中间件作业结果台账）、" \
             "`scenario-#{mode}/refresh-events.json`。"
      out << ""
      out
    end

    def window_table(table, caption)
      lines = []
      lines << "**#{caption}**"
      lines << ""
      lines << "| 窗口 | 样本数 p | 失败 f | 成功 p-f | 耗时合计 ms | 平均成功耗时 | 耗时直方图条目（非零桶） |"
      lines << "| --- | ---: | ---: | ---: | ---: | ---: | --- |"
      [W0, W1].each do |bucket|
        row = table[bucket]
        hist = row["hist_by_label"].select { |_, count| count.positive? }
        hist_text = hist.empty? ? "—" : hist.map { |label, count| "#{label}×#{count}" }.join("，")
        lines << "| #{row["label"]} | #{row["p"]} | #{row["f"]} | #{row["success"]} | " \
                 "#{row["ms_sum"]} | #{row["avg_ms"]}ms | #{hist_text} |"
      end
      lines
    end

    def comparison_section
      a = @scenarios["not_accepted"]["window_table"]["recovery"]
      b = @scenarios["ack_lost"]["window_table"]["recovery"]
      lines = []
      lines << "## 5. 相邻窗口对照总表（恢复后读回）"
      lines << ""
      lines << "| 场景 | 窗口 | 样本数 p | 失败 f | 成功 | 耗时合计 ms | 耗时条目 |"
      lines << "| --- | --- | ---: | ---: | ---: | ---: | --- |"
      [["A 未接受", a], ["B 回执丢失", b]].each do |scene_name, table|
        [W0, W1].each do |bucket|
          row = table[bucket]
          hist = row["hist_by_label"].select { |_, count| count.positive? }
          hist_text = hist.empty? ? "—" : hist.map { |label, count| "#{label}×#{count}" }.join("，")
          lines << "| #{scene_name} | #{row["label"]} | #{row["p"]} | #{row["f"]} | #{row["success"]} | #{row["ms_sum"]} | #{hist_text} |"
        end
      end
      lines << ""
      lines << "作业台账（真实中间件执行记录）与查询读回的对应关系："
      lines << ""
      lines << "| 作业 | 执行窗口归属 | 结果 | 耗时/桶 | 写入窗口键 |"
      lines << "| --- | --- | --- | --- | --- |"
      @scenarios["ack_lost"]["ledger"].each do |job|
        timing = job["status"] == "success" ? "#{job["duration_ms"]}ms → #{job["bucket_label"]}" : "未记录耗时（失败）"
        lines << "| `#{job["klass"]}` | #{job["attributed_window"]} | #{job["status"]} | #{timing} | #{job["written_by"]} |"
      end
      lines << ""
      lines
    end

    def conclusions_section
      a_w0_inc = @scenarios["not_accepted"]["window_table"]["incident"][W0]
      a_w0_rec = @scenarios["not_accepted"]["window_table"]["recovery"][W0]
      b_w0_inc = @scenarios["ack_lost"]["window_table"]["incident"][W0]
      lines = []
      lines << "## 6. 恢复后哪些结果能够确认"
      lines << ""
      lines << "- **跨分钟成功耗时归属 W1，可确认。** `Drill::CrossBoundary` 的 280ms 由 `03:05:30` 的健康刷新写入 " \
               "`j|261204|3:05`（`Drill::CrossBoundary|ms=280`、`|p=1`）和 `h|Drill::CrossBoundary-4-3:5`（`335ms` 桶 +1）；" \
               "两个场景的即时与恢复读回均为 W1 `p=2 f=1 ms=280`（另一个 p/f 来自 W1 失败作业），值班应在 W1 看到这条成功耗时，而非 W0。"
      lines << "- **W1 失败数量可确认。** `Drill::NewWindowFail` 不产生耗时条目，但 `f=1`、`p` 同样 +1；W1 因此是 2 个样本、1 个失败、1 个成功，" \
               "平均成功耗时 280ms。失败不计入耗时均值是真实代码语义，不是丢数据。"
      lines << "- **场景 A（存储尚未接受）的 W0：故障当时不可确认。** 刷新在应用前被替身拒绝，`commands.jsonl` 保留了未应用的 W0 BITFIELD/EXPIRE 尝试，" \
               "但 `redis-store.json` 没有 `j|261204|3:04` 与 `h|Drill::OldWindowOk-4-3:4`；即时查询 W0 为 `p=0 f=0 ms=0 hist=0`（对比台账里 `OldWindowOk` 确实成功过）。" \
               "由于 `flush` 已先 reset 内存，原刷新载荷不会自动重试；恢复方式是依据作业结果/命令日志重驱该样本——演练中通过真实中间件重跑 `OldWindowOk` 并以 W0 时间戳健康刷新，" \
               "恢复读回 W0 变为 `p=#{a_w0_rec['p']} f=#{a_w0_rec['f']} ms=#{a_w0_rec['ms_sum']} hist[20ms]=1`，此后 W0 结果才可确认。"
      lines << "- **场景 B（回执丢失）的 W0：数据本身可确认，刷新状态标“待核对”。** 替身先应用全部 W0 命令再丢弃回执，存储快照含 " \
               "`j|261204|3:04` 的 `OldWindowOk|p=1`、`|ms=12` 与 `h|...-4-3:4` 的 `20ms` 桶计数；即时查询 W0 已是 " \
               "`p=#{b_w0_inc['p']} ms=#{b_w0_inc['ms_sum']} hist[20ms]=1`。值班用查询读回即可确认成功耗时与样本数属于 W0；" \
               "**恢复动作是读回核对，不要重放刷新**——`HINCRBY`/`BITFIELD INCRBY` 均为加法且无幂等键，盲目重放会把 W0 的 p/ms/直方图翻倍。"
      lines << "- **待核对的刷新要按“窗口键 + 回执状态”记账。** 两次演练中故障刷新都明确标记为 `old-window-W0`（`03:04:59`），" \
               "其 `intended_payload` 保存在 `refresh-events.json`：A 类以“存储无键 + 命令 applied=false”判定丢失需补采；" \
               "B 类以“存储有键 + 查询读回一致”判定仅回执丢失、无需补写。"
      lines << "- **粗桶不能定窗口。** `j|261204|3:0` 在两个场景恢复后都混合 W0/W1 计数；定位“哪一分钟的成功耗时/失败数”必须使用分钟键 `j|261204|H:MM` 与直方图键 `h|K-日-时:分`。"
      lines << ""
      lines
    end

    def artifacts_section
      lines = []
      lines << "## 7. 产物清单与复现"
      lines << ""
      lines << "```bash"
      lines << "# 可重复执行（无需 Redis、无需安装 redis-client；仅需 Ruby 3.2+ 标准库）"
      lines << "ruby drills/metrics-window/bin/run_drill.rb"
      lines << ""
      lines << "# 同一套断言的 Minitest 版本（位于仓库 test/ 目录，可直接运行）"
      lines << "ruby test/metrics_window_drill_test.rb"
      lines << "```"
      lines << ""
      lines << "每次运行覆盖写入 `drills/metrics-window/artifacts/`，写入与读回分别落盘："
      lines << ""
      lines << "- `artifacts/DRILL_REPORT.md`：本报告（每次运行重新生成）。"
      lines << "- `artifacts/run-manifest.json`：全部自检断言与总体通过状态。"
      lines << "- `artifacts/scenario-not_accepted/commands.jsonl`：场景 A 实际下发的每条 Redis 命令、`applied` 与故障错误（实际写入证据）。"
      lines << "- `artifacts/scenario-not_accepted/redis-store-after-w0-fault.json` / `redis-store.json`：故障刚结束与恢复后的替身存储快照。"
      lines << "- `artifacts/scenario-not_accepted/query-incident.json` / `query-recovery.json`：真实 Query 在故障后与恢复后的读回（查询读回证据）。"
      lines << "- `artifacts/scenario-not_accepted/job-ledger.json`、`refresh-events.json`、`window-table.json`、`fault-events.json`、`scenario-summary.json`：作业台账、刷新回执事件、窗口对照与全量结果。"
      lines << "- `artifacts/scenario-ack_lost/`：场景 B 同构的一套证据。"
      lines << "- `drills/metrics-window/README.md`：值班演练手册与排障判定流程。"
      lines << ""
      lines
    end
  end
end
