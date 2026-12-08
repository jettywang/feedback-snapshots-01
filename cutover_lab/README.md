# T18 — LISTEN/NOTIFY 来源在线切流验证

这是 `SS-261208-T18`（Ruby + Sequel + PostgreSQL，双实例在线切流）的
端到端动态验证包。它在批次提供的 Linux lab 中运行：每次
`.feedback/lab.py` 调用都会拉起两个全新的 PostgreSQL 17 实例
（`LAB_OLD_HOST` / `LAB_NEW_HOST`）和最多 4 个共享本工作树的客户端容器。

## 被测能力

`lib/sequel/extensions/pg_cutover_subscription.rb` 新增
`Sequel::Postgres::CutoverSubscription`：

- 每个来源库一个独立监听线程 / LISTEN 会话（OLD、NEW 互不影响）。
- 状态变化写入追加式事件表 `state_events`（每来源唯一 `seq`），并在
  **同一事务**内 `NOTIFY`；回滚事务不会留下行或通知。
- 通知按 `(source, seq)` 去重，并周期性/在 drain 时对照持久日志做
  对账补投，因此丢失通知或“先取号、后提交”的长事务都不会造成缺口。
- 每个成功投递的事件写 `notification_receipts` 确认回执（含延迟）。
- 切流结束后协同停止监听（`throw :stop` → `UNLISTEN *` + 排空）、
  join 线程、断开连接；可通过 `pg_stat_activity.application_name`
  证明 `t18-listener-*` 旧监听连接全部退净。

发布侧辅助方法（`DB.extension :pg_cutover_subscription`）：
`create_cutover_tables`、`insert_cutover_event`、`notify_cutover_event`、
`publish_notification_event`、`cutover_subscription`。

## 角色（`LAB_PEER` 0–3，由 `run_peer.rb` 分派）

- `peer 0` `role_coordinator.rb`：启动 CutoverSubscription（bus）、
  一个存量 stock OLD 监听（legacy）、一个在 reload 时被直接拆掉的
  stock OLD 监听（naive，复现“直接重开漏掉旧库尾部”）；驱动屏障、
  收集全部判据、写报告并以退出码表示成败。
- `peer 1` `role_old_writer.rb`：OLD 写入容器。120 条基线延迟样本、
  80 条并发负载、8 个回滚事务；最后打开 `old-tail-boundary` 长事务，
  等 `reload_done`（reload 屏障完成且 naive 已拆除）后才提交，并等待
  OLD 上的确认回执。
- `peer 2` `role_new_writer.rb`：NEW 写入容器。reload 前并行跑波次 A；
  reload 后写 `new-head-boundary` 并等回执；跑 120 条切换后 P99
  延迟样本与波次 B。
- `peer 3` `role_observer.rb`：只用原生 `Sequel#listen` 的独立观察者，
  对两个库各持一个监听会话 + 日志对账，输出 `observer-log.json`。

跨容器协调使用 NEW 上的 `cutover_coord` 键值表；产物写入
`cutover_lab/runs/<LAB_EXPERIMENT>/`，最新人类可读报告写到
`cutover_lab/REPORT.txt`。

## 运行

```sh
# 库能力快速自检（单 peer，真实双 PG）
python3 .feedback/lab.py --seconds 150 -- \
  ruby -I/work/lib cutover_lab/selfcheck.rb

# 完整四容器切流演练（约 1–3 分钟，含排队）
python3 .feedback/lab.py --peers 4 --seconds 240 -- \
  ruby -I/work/lib cutover_lab/run_peer.rb

# 无数据库的纯逻辑检查（本机 Ruby 即可）
bash .feedback/ruby-env.sh cutover_lab/unit_check.rb
```

成功时 peer 0 打印 `CUTOVER_VERIFY_PASS` 并以 0 退出；任一判据失败
打印 `CUTOVER_VERIFY_FAIL` 与失败项，lab 聚合退出码非 0。

## 验收判据（C01–C30，对应题面第 2 段）

- 不中断写入：四个角色容器全程并发；OLD/NEW 写入波次与屏障重叠。
- 回执：`old-tail-boundary`（旧库最后提交）与 `new-head-boundary`
  （新库切换后首批）均有 `notification_receipts` 行，写入方等待成功。
- 回滚不可见：18 个回滚事务的 key 不出现在任何订阅日志或事件表中。
- 顺序与唯一号：bus 每源投递集合与 `state_events` 提交行集合
  key-for-key 相等；seq/key 无重复；bus 与 legacy、observer 三个独立
  订阅的 NOTIFY 顺序一致；延迟提交的 old-tail 是 OLD 最后一个事件。
- 动态反例：naive 监听在 reload 时拆除，确认它收到了切换前流量却
  没收到 old-tail（复现顺序缺口），而 bus 完整收到。
- 延迟：`C29` 要求切换后 NEW 的 P99 ≤ 正常 stock OLD P99 + 150ms。
- 连接退净：OLD 切流后与 NEW 结束后，`pg_stat_activity` 中
  `application_name LIKE 't18-listener-%'` 均为 0，总线线程全部 join。

## 已通过的动态验证（2026-12-09，lab tag `fsd23d2b03cdff4dbb`）

命令：

```sh
python3 .feedback/lab.py --peers 4 --seconds 240 -- \
  ruby -I/work/lib cutover_lab/run_peer.rb
# 聚合退出码 0；peer0 打印 CUTOVER_VERIFY_PASS，31/31 判据通过
```

证据固化在 `cutover_lab/runs/fsd23d2b03cdff4dbb/`（`REPORT.txt`、
`coordinator-report.json`、`latency.json`、`observer-log.json`、
`old/new-writer-status.json`、`PEER_OUTPUT.txt`、`lab-result.json`），
最新人类可读报告同时写到 `cutover_lab/REPORT.txt`。

关键实测数据（两个全新 PostgreSQL 17.12 实例，4 个独立客户端容器）：

- 写入量：OLD 提交 201 个事件（120 基线延迟样本 + 80 负载 + 1 个延迟
  尾事务），另有 8 个回滚事务；NEW 提交 241 个（60+60 负载、120 切换后
  延迟样本、1 个边界头），另有 10 个回滚事务。回滚消耗序列号造成的
  `seq` 空洞与提交集合完全吻合（旧尾 `seq=209` 为 OLD 最后提交）。
- 顺序/唯一号：bus、存量 legacy stock 监听、独立 observer 三方的
  NOTIFY 顺序逐 key 完全一致（`identical`）；bus 每源投递集合与
  `state_events` 提交行 key-for-key 相等（201/201、241/241），
  seq/key 无重复；18 个回滚 key 在任何订阅和表中都不存在。
- 切流竞态：`old-tail-boundary` 长事务在 reload 屏障完成、naive 监听
  拆除之后才提交（18:37:01.216 reload_done → 18:37:01.232 commit），
  bus 经 NOTIFY 以 `origin=notify` 收到并写入 OLD 回执；naive 监听
  只收到切换前 200 个事件、确认漏掉尾事件（复现题面缺口）。
- 回执：`old-tail-boundary` 与 `new-head-boundary` 的
  `notification_receipts` 均为 `acked`，写入容器独立轮询到回执；
  C28 显示 201/201、241/241 事件全部有 bus 回执。
- 延迟（commit-ish → 处理器，120 样本/组）：正常 stock OLD P99
  1.676 ms；切换后 bus NEW P99 2.324 ms；**P99 增量 +0.648 ms**，
  远小于 +150 ms 预算（P50 均在 0.7 ms 以内）。
- 连接退净：OLD 切流后与 NEW 结束后，`pg_stat_activity` 中
  `application_name LIKE 't18-listener-%'` 均为 0（bus/legacy/naive/
  observer 四个角色的后端 PID 全部消失），bus 监听线程全部 join，
  零 handler/receipt/listener 错误。
- 对账兜底：observer 的周期对账在运行中实际捕获过 1 个先于其通知
  处理被扫描到的 `old-load-0068`（随后通知也到达，去重后集合仍
  201/201），验证了持久日志对账路径的价值。

连续第二次同命令复跑（tag `fsc952900241264771`，证据在
`cutover_lab/runs/fsc952900241264771/`）同样 `CUTOVER_VERIFY_PASS`、
31/31、退出码 0、无 `[FAIL]`；该轮共享宿主机竞争更强，P99 增量
+4.212 ms（正常 stock OLD P99 0.823 ms，切换后 bus NEW P99
5.035 ms，max 11.4 ms），仍远低于 +150 ms 预算，说明结论对调度
竞争稳定。

无数据库依赖的库逻辑检查：`bash .feedback/ruby-env.sh cutover_lab/unit_check.rb`
输出 `UNIT_CHECK_PASS`（13/13）。仓库风格 minitest 规格在
`spec/extensions/pg_cutover_subscription_spec.rb`（需项目开发 gem 组，
含 `minitest-global_expectations`）。
