# T28 验收结论：pipeline 同步段回执与双库切换失联状态

**结论：`ACCEPTANCE_VERDICT=PASS`，13/13 门限通过，lab 退出码 0。**
完整设计、机制与复跑步骤见 [`acceptance/README.md`](acceptance/README.md)；
机器裁决见 [`acceptance/latest-report.json`](acceptance/latest-report.json)
（本次运行目录 `acceptance/runs/fs3aaba675bbc04ed7/`）。

## 复跑（两套独立 PostgreSQL + 2 个客户端容器，由实验室 fixture 提供）

```sh
bash acceptance/run_lab.sh
# 等价：
python3 .feedback/lab.py --peers 2 --seconds 220 -- python acceptance/run_acceptance.py
```

## 本次实测（2026-12-08，实验 `fs3aaba675bbc04ed7`）

- 环境：OLD `10.4.2.2:5432` / NEW `10.4.2.3:5432`，PostgreSQL 17 容器；
  Psycopg 3.3.10 工作区源码 + `psycopg-binary`（`impl=binary`，libpq 18.0.7）。
- 事故复现（旧乐观回执）：8 条同批 pipeline、第 4 条 CHECK 失败，旧台账声称
  8/8 已提交，同步边界后库内 **0 行**（整段隐式事务回滚 + 后续 `PIPELINE_ABORTED`）。
- F1 同步边界前约束失败快照：`failed=1`（`CHAOS-...-p3`，SQLSTATE `23514`，
  两库均无该行）、`not_executed=7`、该段 `committed=0`；独立干净段 3 条已提交
  并随切换迁移到 NEW；7 条未执行键按业务号在 NEW 幂等补送，全部 `committed`。
- 切换边界：drain 屏障确认负载线停写 OLD；`biz_records` OLD 2203 行 → NEW
  迁移后 `old_keys_missing_in_new=[]`，幂等 `ON CONFLICT DO NOTHING`。
- F2 边界后连接中断：两轮 `pg_terminate_backend` 均成功（pid 80/88 等价物），
  写进程捕获连接丢失、重连、按键对账补送；48+120=168 键最终全部 committed
  且 NEW 各恰好一行。
- 并行正常生产线（独立负载容器 peer 1）：4500/4500 committed、0 失败；
  全部 4679 条回执与目标库事实比对 **0 不一致**；两库重复业务号组均为 0。
- 吞吐（专用空表、1s 预热、5×3s 中位）：OLD 51,044 TPS、NEW 53,359 TPS，
  solo 比 1.045；4 对交错配对 OLD 53,368 / NEW 53,368，**比值 1.0000**
  （门限 ≥0.85）；负载节拍速率比 1.023；18 个压测轮次无 pipeline 错误。

## 交付代码

- `acceptance/bizwriter.py`：以目标库为准的 pipeline 批量写进程
  （边界后按键对账、缺失键逐行幂等恢复、三态回执、断线重连、压测与迁移、故障注入）。
- `acceptance/run_acceptance.py`：peer0 编排/核验/裁决，peer≥1 持续负载线；
  文件协调协议与全部门限。
- `acceptance/probe_semantics.py`：pipeline 段回滚 / `PipelineAborted` /
  后端 kill 对账的机制探针。
