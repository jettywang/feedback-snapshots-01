# T28 — producer-pool old-borrow release across a broker cutover

Executable acceptance drill for `FB-20261209-SS-T28`（Kombu + 双 RabbitMQ）。
判据来自题面定稿：

> 换手确认后的新流量应走当前端点，旧借用者可在原端完成此前已受理的操作。
> 迟来的归还不占新池的有效容量，正常发布零失败且 P99 小于 90 毫秒，
> 连接峰值不超两池的配置总额。

## 被测机制

`kombu.pools.ProducerPool.cutover(endpoint)` 把池旋转到一个独立的新代次
（generation）：

- 调用前 `pool.acquire()` 借出的生产者属于旧代次，其 release 闭包绑定旧
  `ProducerPool`/`ConnectionPool`；cutover 后新借用一律走最新代次，不再受旧
  代次 `limit` 个长期借用占满队列的阻塞。
- 旧借用者仍持有旧端点连接，可在 cutover 之后把已受理操作发到旧 broker；其
  迟来的归还只回到旧代次的空闲队列与 `_dirty` 计数，不进入新代次容量。
- 每个代次拥有独立、同额的连接池（`limit`），结构上连接峰值 ≤ 两代配置之和
  （本演练主池 `2*T28_POOL_LIMIT`，外加独立 fleet 进程的 `3*2*T28_FLEET_LIMIT`）。

## 在隔离 Linux 夹具中运行（真实双 RabbitMQ）

在仓库工作区宿主侧提交给 `.feedback/lab.py`（夹具注入 `LAB_OLD_HOST` /
`LAB_NEW_HOST` / `LAB_USER` / `LAB_PASSWORD`，管理端口 15672）：

```sh
.venv/bin/python .feedback/lab.py --seconds 240 -- \
  python /work/pool_cutover_lab/drill.py
```

也可直接在已具备 Kombu 与 broker 网络的环境运行：

```sh
python pool_cutover_lab/drill.py
T28_POOL_LIMIT=4 T28_SHORT_THREADS=8 T28_FLEET_PEERS=3 \
  python pool_cutover_lab/drill.py
```

产物写入 `pool_cutover_lab/runs/<run_id>/`：`short.jsonl`（每次短消息调用的
端点与耗时）、`old-inflight.jsonl`、`fleet-<peer>.jsonl/summary.json`（独立
进程）、`cutover_confirmed.json`（换手确认屏障）、管理 API 连接采样与
`report.json`（逐项 checks 与 `acceptance_pass`）。全部检查通过时进程退出码
为 0 并打印 `T28_DRILL_PASS`。

## 本地无 broker 自检

使用 Kombu `memory://` 传输在单进程内跑同一套时序与断言（fleet 以线程代替
独立进程，跳过管理 API 采样）：

```sh
python pool_cutover_lab/drill.py --memory
```

库行为的确定性回归在 `t/unit/test_pool_cutover.py`（13 个用例，含旧借用阻塞
复现、归还代次路由、端到端投递、P99 与连接预算）。
