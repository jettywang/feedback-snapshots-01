# field_wal：两个现场库切 WAL 的逐库可信回执与崩溃演练

面向「批量给 sqlite-utils 管理的现场库切换 `journal_mode=WAL`」的运维场景。
上游 `sqlite_utils.Database.enable_wal()` 只执行 `PRAGMA journal_mode=wal`，
**不检查 pragma 实际返回值**：在长读事务持有共享锁时，pragma 会
`database is locked` 或返回旧模式；而 WAL 模式下已提交写入可能还留在
`-wal` 中、主文件尚未 checkpoint。只看「命令没抛异常 / 报告说成功」会在
重开后发现真实模式与回执不一致，或用只拷贝主文件的备份丢掉 WAL tail。

本包在 sqlite-utils 之上加了一层「逐库可信回执 + 崩溃对账 + 可复现演练 +
独立重开验收」。

## 一键演练

```sh
# 用仓库自带 .venv（已以 editable 方式安装 sqlite-utils）
.venv/bin/python -m field_wal.drill run --workdir field_drill_work
# 或
field_wal/run_drill.sh field_drill_work
# 或直接跑 pytest（临时目录，约 3 秒）
.venv/bin/python -m pytest tests/test_field_wal_drill.py -q
```

成功时最后一行是 `DRILL PASS: 17/17 checks`，并产出：

- `field_drill_work/report.md` / `report.json`：逐库真实 PRAGMA、回执状态、
  旧快照/当前值、写入 exactly-once、延迟统计与全部检查明细；
- `field_drill_work/drill-result.json`：各阶段结构化记录；
- `field_drill_work/state/receipts/<db-id>.json`：逐库原子回执；
- `field_drill_work/state/events.jsonl`：只追加的审计事件；
- `field_drill_work/evidence/`：子进程读到的快照、写入回读、屏障同步、
  主文件-only 副本及其观察、三次 apply 的 summary、expectations；
- `field_drill_work/logs/`：每个子进程与每次 apply/verify 的完整日志
  （含 `apply-1.log` 里的 `FAULT_INJECTED ... exit 137`）。

## 演练如何对应题目要求

时序全部用**真实 OS 子进程 + 文件屏障**编排，不是进程内模拟：

1. 初始化两个 DELETE 模式库 `site-a`、`site-b`，各有 `kv.marker`
   （`gen-1`）和主键表 `write_log`（含 seed 已确认写入）。
2. `site-a` 启动长读事务读者 `reader-old-a`，读到并持有 `gen-1` 快照。
3. 第一次批量 `apply` 带故障注入 `FIELD_WAL_FAULT=crash-after-switch:site-b`：
   - `site-a` 的 pragma 在长读者占用下两次 `OperationalError: database is
     locked`（busy_timeout 250ms），回执如实落为 `busy`，批次继续；
   - `site-b` 执行切换、同连接读回 `wal` 后，进程 `os._exit(137)`
     （等价崩溃），**确认回执尚未写入**，回执停在 `switching`；
   - 事后用新连接探测：A 真实模式仍为 `delete`（header 1,1），
     B 真实模式已是 `wal`（header 2,2，模式持久化在库头）。
4. 崩溃后、旧读者退出前发起独立写入（屏障同步保证「写入已发起」先于
   读者释放）：
   - `site-b` 先开旧快照读者 `reader-old-b`（读 `gen-1` 并持有）；
     写入者在 `before_commit` 屏障等待，放行后在 WAL 下提交 `gen-2`；
     旧读者**同一事务内复读仍是 `gen-1`**，新连接读当前 `gen-2`；
   - `site-a` 的写入者执行完 DML 停在提交前（DELETE 模式提交需要排他锁，
     被长读者阻塞）；编排先释放 `reader-old-a`（其末次同事务读仍为
     `gen-1`），再放行写入，`gen-2` 提交成功；
   - 在 `site-b` 读者仍存活时，只拷贝 `site-b.db` 主文件到独立目录
     （不拷 `-wal`）：该副本读到冻结的 `gen-1` 且只有 seed 行，而现场
     连接读到 `gen-2` 与 `indep-site-b-001`——直观复现「主文件比 WAL
     已确认写入旧」。
5. 第二次 `apply`（重试/对账）：
   - `site-a` 读者已退出，切换成功，回执 `switched -> confirmed`；
   - `site-b` 探测到真实模式已是 `wal` 但回执未确认，**不重跑任何数据
     变更**，只把缺失回执补为 `confirmed` 并标注
     `recovery.kind=wal_durable_without_confirmed_receipt,
     previous_state=switching`（outcome=`reconciled`）。
6. 第三次 `apply`：两库均 `already_confirmed`，回执文件 sha256
   前后不变（纯 no-op，只追加审计事件）。
7. 两库各做一轮统一 WAL 快照探针：持有 `gen-2` 快照的读者在 `gen-3`
   提交后同事务复读仍为 `gen-2`，新连接读到 `gen-3`。
8. 以全新进程运行 `field_wal.verify` 重开两库，按真实 `PRAGMA
   journal_mode`、库头字节、回执、`write_log` 计数与证据文件核对，并做
   200ms 小读与小写延迟门（小写走专用 `latency_probe` 表，不影响 `write_log` 判据）。

最终每个库都有可直接判读的两个值：旧快照读取（`gen-1`/`gen-2`，来自
持事务读者的同事务读）与重开当前值（`gen-3`）；三个写入编号
`seed-<site>-001`、`indep-<site>-001`、`snap-<site>-001` 在每库
`write_log` 中各恰好一行。实测应用栈小读 max 约 0.1ms 量级（含 sqlite-utils 点读），小写（探针表
INSERT/UPDATE）max 同样远低于 200ms；sqlite3 CLI 含进程启动约 5–17ms，仅旁证。

## 生产用法

```sh
# 两个现场库批量切换；回执/事件放到独立状态目录
.venv/bin/python -m field_wal.maintain apply \
  --state-dir /var/lib/field-wal-receipts \
  --db site-a=/data/现场库-a.db \
  --db site-b=/data/现场库-b.db \
  --busy-timeout-ms 5000 --attempts 3 --retry-delay-ms 1000 \
  --summary-out /var/lib/field-wal-receipts/apply-summary.json

# 也支持清单文件：{"databases":[{"id":"site-a","path":"..."}, ...]}
.venv/bin/python -m field_wal.maintain apply --state-dir DIR --manifest sites.json

# 查看逐库回执
.venv/bin/python -m field_wal.maintain status --state-dir /var/lib/field-wal-receipts
```

退出码：`0` 所有库均已确认；`3` 有库仍 `busy`/`failed`（回执里有逐次
错误，可直接重跑同一命令）；`2` 参数/清单错误。重复执行同一命令是安全
的：已确认且真实模式为 `wal` 的库直接 no-op；数据库已是 WAL 但回执缺失
（崩溃窗口）时只补回执。

回执文件 `<state-dir>/receipts/<db-id>.json` 为原子写（临时文件 +
`fsync` + `os.replace` + 目录 fsync），关键字段：`state`
（`switching|confirmed|busy|failed`）、`change_id`（按库绝对路径确定性
派生，幂等键）、`attempts[]`（每次 pragma 的请求值、busy_timeout、
实际观察、错误）、`verification`（独立新连接的 `journal_mode` 与库头
18/19 字节）、`recovery`（崩溃对账说明）。

## 独立验收

```sh
.venv/bin/python -m field_wal.verify --workdir field_drill_work
```

`verify` 只通过 SQLite/sqlite-utils 读取现场库（不依赖维护脚本自报），
检查项包括真实模式、sqlite-utils 视角、回执与恢复历史、写入 exactly-once、
旧快照/当前值证据、冻结的主文件-only 副本、以及 200ms 延迟门；
全部通过时退出 0 并写 `report.json`/`report.md`。

## 模块组成

- `field_wal/receipts.py`：原子 JSON 回执、事件日志、独立模式探测
  （`PRAGMA journal_mode` + 库头版本字节）。
- `field_wal/maintain.py`：批量维护 CLI 与逐库状态机、忙等重试、
  崩溃注入钩子（仅演练用环境变量）。
- `field_wal/sites.py`：演练用两库初始化与目录布局。
- `field_wal/children.py`：`reader`（持有旧快照）与 `writer`
  （主键化独立写入、可选提交前屏障）子进程。
- `field_wal/drill.py`：完整故障演练编排。
- `field_wal/verify.py`：重开独立验收、延迟基准与 Markdown/JSON 报告。
- `tests/test_field_wal_drill.py`：同一演练的 pytest 入口。
