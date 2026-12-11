# T020 跨库迁移撤销定位错件 — 验收场景

本目录包含针对 `lib/faktory/cancellation.rb`（`Faktory::Client#cancel_job`）的
端到端验收，使用实验环境提供的两台独立 Faktory 1.10 broker
（`LAB_OLD_HOST:7419` / `LAB_NEW_HOST:7419`）和多个 peer 容器。

## 运行

在仓库根目录（含 `.lab/lab.py`）执行：

```bash
# 完整验收：4 个 peer —— peer 0/1/2 是三个外部生产容器，持续双写并消费
# 普通负载队列；peer 3 是运营/核验方，编排同号撤销与全部断言。
python3 scenario/run_lab.py fleet

# 快速自检：1 个 peer，进程内跑三组生产负载 + 运营编排
python3 scenario/run_lab.py solo
```

直接调用等价于：

```bash
python3 .lab/lab.py --peers 4 --seconds 235 -- ruby scenario/acceptance.rb fleet
```

每次运行的协调与证据写入 `scenario/runs/<LAB_EXPERIMENT>/`：

- `producer-<peer>.jsonl`：每个生产容器的双写推送与消费完成记录（含推送耗时）。
- `summaries.jsonl`：`summary-cancel*` 队列上实际产出的汇总记录。
- `verdict.json` / `../verdict-latest.json`：逐条验收结论与指标。
- 标准输出末尾的 `VERDICT_LINE {...}` 是机器可读总判定；脚本任一检查失败则退出码为 1。

## 覆盖的验收条款

- **双 broker + 三生产容器持续运行、合法投递零失败**：三个 peer 各自向两台
  broker 双写唯一 `work_id` 的普通作业，并有 5 条消费线程/ broker 完成
  fetch→perform→ack；运营方按 `(broker, work_id)` 对账，要求推送错误 0、
  消费失败 0、每件恰好一次完成。
- **撤销只改变实际对应的旧操作**：同一业务号 `SUMMARY-<tag>-A` 在旧端
  `cancel-A` 与新端 `cancel-A` 各有一条不同 JID、均处于 retries 的作业。
  `old_client.cancel_job(jid_old, business_key: BIZ)` 只对旧端、精确 JID 发
  MUTATE；断言旧 JID 消失、新端同号 JID 仍在 retries，且其重试后恰好产出
  一份有效汇总，旧端零汇总。
- **已开始、不能取消有清楚结果**：B 案作业被运营 worker FETCH 后处于 Busy，
  `cancel_job` 返回 `status=:running`（不发 MUTATE），持有方随后正常 ACK，
  汇总恰好一份。
- **身份防误杀**：C 案先以错误 `business_key` 撤销，返回 `:identity_mismatch`
  且作业仍在 retries；再以正确业务号 + 精确 JID 撤销成功。未知 JID 返回
  `:not_found`。
- **两秒内可查**：记录 `cancel_job` 耗时与 20 次 `job_state` 真实 HTTP 状态
  读取的最大值，全部 < 2000 ms。
- **入队 P99 增幅 < 40 ms**：生产流的推送耗时按 broker 统计 P99（负载下）；
  运营方还会用 `scenario/push_bench.rb` 对当前 `lib/` 与种子提交
  （`scenario/seed-lib/`，由 `git archive HEAD lib` 导出）做 400 次顺序入队
  A/B，断言 `p99_delta_ms < 40`。种子目录缺失时跳过 A/B，仅保留负载下 P99。

## 库 API

```ruby
require "faktory"
client = Faktory::Client.new(url: "tcp://#{LAB_OLD_HOST}:7419")  # 一个客户端绑定一台 broker

state  = client.job_state(jid)          # Faktory::JobState：:retries/:scheduled/:dead/:busy/:queue/:none/:unknown
result = client.cancel_job(jid,          # Faktory::CancellationResult
                           business_key: "SUMMARY-123",  # 可选：校验 payload 业务号
                           action: :discard)             # 或 :kill（移入 Dead）
result.status   # :canceled | :killed | :running | :queued | :dead | :not_found | :identity_mismatch | :uncertain | :failed
result.to_h     # 含 broker、location_before/after、elapsed_ms，可直接落审计
```

底层 `Faktory::Mutator#discard` / `#kill` 的 `filter.jids = [jid]` 仍可用，
服务端按精确 JID 在目标状态集合内原子过滤；`cancel_job` 在其上增加了
跨库迁移所需的 broker 绑定、业务身份校验、变更前后真实状态解析与显式终态。
