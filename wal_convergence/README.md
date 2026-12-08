# APSW WAL 收敛验证套件

这套工具用可重复、可逐步核实的方式，验证 SQLite/APSW 在 **WAL 模式 + 长读者 +
两条持续提交的写入** 下的检查点收敛行为，并注入一次真实的 BUSY 检查点和一次写进程
异常退出。所有判断都基于落盘的 JSONL 指标与独立采样，而不是一次性断言。

## 背景：为什么 WAL 会一直涨

WAL 里只要还有某个读者需要的历史帧，检查点就不能回收这部分日志。

- 一个长期打开报表事务的读者会把它打开时的快照（snapshot）钉住。
- 此时 PASSIVE 检查点仍可把已提交帧**复制进数据库文件**（`db_page_count` 增长，
  这是真实进展），但无法执行 restart/truncate，所以 `-wal` 文件不缩小。
- 等长读者释放事务后，TRUNCATE 检查点才能把 WAL 截回接近 0。

本套件用只读采样独立观察到这两点：采样期间数据库页数从约 2 页增长到 800+ 页，
而 WAL 字节数同时涨到 16 MiB 以上，且长读者的查询结果始终不变。

## 运行

使用仓库内已构建的 APSW（根目录的 `apsw/` 源码目录会遮蔽已编译扩展，因此通过包装
脚本把仓库根放进 `sys.path`）：

```bash
python3 run_wal_check.py all                       # 跑全部四个场景
python3 run_wal_check.py convergence --out DIR     # 只跑长读者收敛
python3 run_wal_check.py busy        --out DIR     # 注入 BUSY 检查点
python3 run_wal_check.py crash       --out DIR     # 写进程硬崩溃后恢复
python3 run_wal_check.py latency     --out DIR     # P99 写入延迟对比
```

进程退出码为 0 表示所有验收项通过，非 0 表示有 FAIL，便于接入 CI。

## 四个场景与验收口径

### convergence（长读者收敛）

- 报表读者先 `BEGIN` 并记录快照（count + 校验和 + max(id)），全程不提交。
- 两个写者进程持续小事务提交；指定其中一个写者在**自己的提交连接**上周期性发起
  PASSIVE 检查点（与 SQLite WAL hook 的运行位置一致）。不让两个连接同时检查点，
  否则它们会互相争抢 WAL 锁、彼此饿死。
- 只读采样线程以 `mode=ro` 打开连接，只读取真实 WAL 字节数与页数，不参与加锁。
- 验收：
  - 长读者快照自始至终不变；
  - WAL 真实大小涨过 16 MiB；
  - 采样观察到 WAL 增长，且数据库页数增长（帧被复制进库）但 WAL 不收缩；
  - 读者持有时 TRUNCATE 报 `BusyError`，**不误报已回收**；
  - 读者释放后 2 秒内 WAL 回到 16 MiB 以下（实测约 1 ms、截到 0 字节）；
  - 新读者能看到比冻结快照更新的一致时间点。

### busy（检查点报忙）

- 另一个进程 `BEGIN IMMEDIATE` 持有写锁；检查点连接把 busy handler 设为立即放弃。
- FULL 检查点立刻抛出 `apsw.BusyError`（实测亚毫秒），证明是真实报忙而非静默等待。
- 释放写锁后用带等待的连接重试同一检查点，成功返回帧计数。

### crash（写进程异常退出）

- 一个写者提交 20 行后调用 `os._exit(0)`，跳过连接关闭与 atexit，模拟硬崩溃。
- 崩溃前已存在的读者在崩溃后仍读到原快照（一致时间点）。
- 重新打开后 `PRAGMA integrity_check = ok`，20 行全部存在（无写丢失），
  新读者读到与恢复后状态完全相同的单一时间点。

### latency（写入延迟预算）

- 每轮先测无竞争的小事务提交，再测“第二写者 + 锁等待”下的提交，各 400 次，共 3 轮。
- 记录每次提交耗时与 busy handler 调用次数（真实锁等待证据）。
- 验收：竞争场景相对基线的 P99 增量中位数 ≤ 25 ms（实测远低于 1 ms），
  且轮次间 TRUNCATE 保持 WAL 有界。

## 产物（逐步核实）

每个场景在输出目录生成：

- `<name>.events.jsonl`：逐事件指标（WAL 采样、检查点尝试、快照、崩溃恢复等）；
- `<name>.result.json`：汇总结果与每条验收项的 PASS/FAIL 及可读细节；
- `data/app.db`、`data/app.db-wal`、`data/app.db-shm`：真实数据库文件。

例如只看收敛过程中 WAL 字节与页数的变化：

```bash
python3 - <<'PY'
import json
for r in map(json.loads, open("DIR/convergence/convergence.events.jsonl")):
    if r.get("kind") == "wal_sample":
        print(r["sample"], r["wal_bytes"], r["db_page_count"])
PY
```

## 测试

```bash
.venv/bin/pytest tests/ -q                 # 快速单元测试（默认跳过 integration）
.venv/bin/pytest tests/ -q -m integration  # 含真实建库的集成测试
```

## 关键实现注意事项

- APSW 的 `Cursor` 没有 `lastrowid`，用 `INSERT ... RETURNING id` 取行 ID。
- `PRAGMA wal_frame_count` 在本构建（APSW/SQLite 3.54.1）不返回数据；WAL 帧数以
  `Connection.wal_checkpoint` 的返回值和 `-wal` 文件真实大小为准。
- PASSIVE 在拿不到 WAL 锁时可能返回 `(-1, -1)`（非异常）或由独立连接表现为无进展；
  因此“检查点有进展”以数据库页数增长这一可观测事实为准，而非仅看返回帧计数。
