# 跨月账本查询的绑定取证方案（Peewee 4.5.3 / SQLite / Python 3.12）

> 对应工单 `FB-20261205-WORK-58520`：后台排障日志只输出模型名 `LedgerEntry`，无法判定一次查询读的是哪个月的账本。
> 本目录提供一个**自包含、可重复运行**的取证脚本与结构化证据；不修改 Peewee 源码，全部为新增交付物。

## 一、结论先行

- **模型名不是账本坐标**。两个月可以各有一个同名模型类 `LedgerEntry`、同一张表 `ledger_entry`，生成的 SQL 与参数逐字相同（本次实测 SHA-256 前缀均为 `2c455485a0501319`）。日志只打 `model.__name__` 时，两条日志字节级相同，无法回推月份。
- **Peewee 的“构造查询 / 绑定模型 / 真实执行”是三个不同时点**，数据库解析规则也不同（源码见下）：
  1. `Model.select()` 构造查询时，把当时的 `model._meta.database` 快照进 `Query._database`（`peewee.py:8297`）。此后 `query.sql()` 只做 SQL 编译，**不开连接、不执行**（`peewee.py:2191`）。
  2. `db.bind_ctx([Model])` 临时改写模型元数据上的绑定，进入时保存旧值、退出时原样恢复（`peewee.py:7714`、`peewee.py:7722`；入口 `peewee.py:4139`、`peewee.py:8140`）。它**不会**回溯改写已经构造好的查询对象里的 `_database`。
  3. 真正读库发生在执行期：`Query.execute()` 用 `database = self._database if database is None else database` 解析目标库（`peewee.py:2129`），随后 `Database.execute → execute_sql → _execute_cursor → cursor.execute`（`peewee.py:2211`、`peewee.py:3881`、`peewee.py:3863`）。
- **唯一能定月份的证据是执行游标背后的真实连接**：进程内连接对象 `id(conn)` + `sqlite3` 的 `PRAGMA database_list` 返回的文件绝对路径 + 实际返回行 + 发生阶段。模型名、SQL 文本、甚至计划出生时的绑定都只是线索。
- **一个仍未执行的计划，在取证凭证上必须处于 `PLAN_GENERATED_NOT_EXECUTED`（计划已生成、从未执行）状态**：只能登记静态声明，不能登记连接、行数、读取时间，也不计入账本访问。

### 三条绑定解析规则（实验逐条验证）

| 调用方式 | 执行时使用的库 | 本次实测结果 |
| --- | --- | --- |
| 计划构造后直接 `plan.execute()`（即便期间模型被 `bind_ctx` 改绑） | 计划构造期快照的出生库 | 十月出生的 `plan_oct` 在十一月上下文里普通执行，仍读 `ledger_2026_10.db`（E2） |
| `plan.execute(db_other)` / `db_other.execute(plan)` 显式移交 | 调用时传入的库 | 十月生成的 `plan_oct` 移交 `db_nov` 后读 `ledger_2026_11.db`，返回十一月行（E3，核心反例） |
| `bind_ctx` 上下文内**新构造**的计划再执行 | 构造时刻的当前有效绑定 | 十月同名模型在十一月上下文内新建计划，出生绑定即十一月库（E4） |

补充：两个月模型均使用 `playhouse/shortcuts.py:284` 的 `ThreadSafeDatabaseMetadata`。其 `database` 是 thread-local 属性（`playhouse/shortcuts.py:301`）：首次绑定写共享默认值，之后每个线程的有效值取 `threading.local`；Peewee 的连接状态同样是 thread-local（`peewee.py:3667` 的 `_ConnectionLocal`）。这正是“后台线程 + 同名模型/SQL 经真实连接读出不同月份数据”的机制基础，取证必须带 `thread_id` 串联。

## 二、可重复运行

在仓库根目录（本文件位于 `ledger-forensics/` 下）：

```sh
.venv/bin/python ledger-forensics/ledger_audit.py
# 或直接用系统 Python（脚本会把仓库根加入 sys.path，加载本快照的 peewee.py）：
python3 ledger-forensics/ledger_audit.py
```

脚本每次运行都会**重建**两个账本与全部证据，结尾跑 16 条不变量校验，全部通过则退出码 `0`（已在 `.venv` Python 3.12.11 / Peewee 4.5.3 / SQLite 3.50.4 下连续复跑验证）。

产物（`ledger-forensics/evidence/`）：

- `ledger_2026_10.db`、`ledger_2026_11.db` —— 两个本地账本，同 schema、同表名 `ledger_entry`、同模型名 `LedgerEntry`，行数据互不相同；
- `audit_events.ndjson` —— 29 条按序编号的审计记录：阶段标记、绑定快照、计划身份、朴素日志复刻、**每个真实 SQL 执行事件**（SQL/参数、`db_obj_id`、`conn_obj_id`、`PRAGMA database_list`）、查询结果行、未执行计划凭证；
- `audit_report.json` —— 汇总报告与 16 条校验结果；
- `transcript.txt` —— 人类可读笔录（即脚本 stdout 留档）。

## 三、四阶段取证设计（与脚本阶段码一一对应）

| 阶段码 | 边界动作 | 证据记录 | 取证要点 |
| --- | --- | --- | --- |
| `S1_GENERATE_ONLY` | 定义两月同名模型；构造 `plan_oct`/`plan_nov`；调用 `.sql()` 编译；复刻只含模型名的故障日志；另建一个全程不执行的 `pending_plan` | `binding_baseline`、`plan_generated`×2、`naive_log_ambiguity`、`pending_plan_created` | S1 期间 `sql_execution` 事件数为 **0**；两月 SQL/参数/哈希相同；朴素日志两行字节一致；计划 `_cursor_wrapper is None` |
| `S2_ENTER_TEMP_BINDING` | `with db_nov.bind_ctx([OctLedger])` 进入十一月临时绑定，仅读取绑定快照，不执行查询 | `binding_context_enter`（before/inside 双快照） | 上下文内 `OctLedger._meta.database` 的有效 `db_obj_id` 变为 `db_nov`；ThreadSafe 共享默认仍指十月、thread-local 指十一月；进入动作 SQL 事件数为 **0** |
| `S3_REAL_EXECUTION` | 在临时上下文内执行 4 个分发：E1 十一月原生计划；E2 十月旧计划普通执行；E3 十月计划显式移交十一月连接；E4 上下文内新建计划 | `query_dispatch` + `sql_execution` + `query_result` ×4，每条执行事件带连接指纹 | 以执行事件的 `PRAGMA database_list` 文件和真实行定月份；E3 复现“一月生成、二月真读” |
| `S4_RESTORE_REQUERY` | 退出 `bind_ctx`，确认绑定恢复，用十月模型重新查询 | `binding_context_exit`、S4 `query_dispatch/execution/result` | 退出后有效绑定 `db_obj_id == db_oct`；退出动作零 SQL；再查重新读到十月行 |
| `PENDING_PLAN_VOUCHER` | 收尾核对 `pending_plan` 从未执行 | `pending_plan_voucher` | 状态 `PLAN_GENERATED_NOT_EXECUTED`，无连接/行/执行事件 |

### 本次实跑查到的真实行、连接与阶段（2026-12-06 01:23 那次运行）

> `id()` 对象标识是进程内值，每次运行会变；可重复的是文件路径、行内容、阶段/事件序号与校验结论。逐次值以当次 `audit_events.ndjson` / `transcript.txt` 为准。

两个账本的种子真实行（经标准库 `sqlite3` 独立复核，绕过 Peewee）：

- 十月 `ledger_2026_10.db`：`(1, MONTH_CLOSE, 十月月末结账·主营收入, 100000)`、`(2, DAILY, 十月日常记账·办公用品, 326)`、`(3, MONTH_CLOSE, 十月月末结账·结转成本, 58400)`。
- 十一月 `ledger_2026_11.db`：`(1, MONTH_CLOSE, 十一月月末结账·主营收入, 210000)`、`(2, DAILY, 十一月日常记账·差旅报销, 1580)`、`(3, MONTH_CLOSE, 十一月月末结账·结转成本, 76200)`。

审计查询为 `entry_code = 'MONTH_CLOSE' ORDER BY id`，两月 SQL 文本与参数完全相同（`sql_sha256_16=2c455485a0501319`）：

| 分发 | 阶段/事件 seq | 计划出生绑定 | 真实执行连接（db id / conn id） | `PRAGMA database_list` 文件 | 查到的真实行（id, month, amount） |
| --- | --- | --- | --- | --- | --- |
| E1 十一月原生 | S3 / seq 14 | 十一月库 `0x1039d1640` | db `0x1039d1640` / conn `0x1038ea5c0` | `.../evidence/ledger_2026_11.db` | `(1,2026-11,210000)`、`(3,2026-11,76200)` |
| E2 十月旧计划普通执行 | S3 / seq 17 | 十月库 `0x10399bdd0` | db `0x10399bdd0` / conn `0x1038ea4d0` | `.../evidence/ledger_2026_10.db` | `(1,2026-10,100000)`、`(3,2026-10,58400)` |
| E3 十月计划移交十一月（核心反例） | S3 / seq 20 | 十月库 `0x10399bdd0` | db `0x1039d1640` / conn `0x1038ea5c0` | `.../evidence/ledger_2026_11.db` | `(1,2026-11,210000)`、`(3,2026-11,76200)` |
| E4 临时上下文内新建 | S3 / seq 23 | 十一月库 `0x1039d1640` | db `0x1039d1640` / conn `0x1038ea5c0` | `.../evidence/ledger_2026_11.db` | `(1,2026-11,210000)`、`(3,2026-11,76200)` |
| S4 恢复后再查 | S4 / seq 27 | 十月库 `0x10399bdd0` | db `0x10399bdd0` / conn `0x1038ea4d0` | `.../evidence/ledger_2026_10.db` | `(1,2026-10,100000)`、`(3,2026-10,58400)` |

朴素故障日志对两个模型都输出同一行：`[background-query] model=LedgerEntry`（脚本记录 `lines_byte_identical=true`）。E3 证明：**日志里的模型名是十月的类、计划在十月生成，但真实读取发生在十一月连接、返回十一月行**——这正是“只输出模型名无法解释读哪个月”的可复现机理。

## 四、未执行计划在凭证上的状态

脚本中 `pending_plan`（十月 `entry_code='DAILY'` 查询，`sql_sha256_16=939e00a1fb0960bd`）从 S1 建档到进程结束从未被分发，收尾记录（NDJSON seq 29）为：

```json
{
  "kind": "pending_plan_voucher",
  "voucher_state": "PLAN_GENERATED_NOT_EXECUTED",
  "executed": false,
  "execution_event_seqs": [],
  "connection": null,
  "observed_rows": null
}
```

取证凭证对这类对象的正确记账方式：

- **应登记**：计划标识（`plan_id`/对象 `id`）、模型限定名 `__module__.__qualname__` 与 `model_class_id`、表名、SQL 文本与哈希、参数、构造阶段/时间、构造期出生绑定（仅作线索）、创建线程。
- **不应登记**：真实连接 id、账本文件、`PRAGMA database_list`、返回行、执行耗时、执行时间戳；也不得把它计入“本月账本被查询/访问”的计数。
- 判据：只有出现 `sql_execution`（经过 `_execute_cursor`/`cursor.execute`）事件并能关联到连接指纹，才算一次真实访问；`Query` 对象存在、`.sql()` 可编译、甚至日志里打印了模型名，都属于**计划声明**而非访问证据。

## 五、搬到真实排障的取证方案

1. **固定现场**：保存进程与线程信息、Python/Peewee/SQLite 版本；复制所有月份账本文件（若有 `-wal`/`-shm` 先做 checkpoint 或一并复制），记录 `shasum -a 256` 与文件路径；保留原始排障日志与时间戳/时区。
2. **在执行咽喉打点**：包装每个 `Database` 实例的 `_execute_cursor`（本脚本 `install_execution_tracer` 可直接复用），在调用原方法前记录：阶段/业务动作标签、`thread_id`、`sql`、`params`、`id(db)`、`id(db.connection())`、`PRAGMA database_list`、异常与耗时。也可用 `db.query_hooks`（`QueryEvent`），但 hook 只给 SQL/参数/耗时，连接指纹仍需在 hook 内取 `db.connection()`。
3. **日志字段升级**：把“只打模型名”换成结构化一行：
   `stage, thread_id, model_fqname, model_class_id, table_name, plan_id, sql_sha256, birth_db_target, dispatch_exec_db_id, exec_db_id, conn_id, ledger_file(PRAGMA), row_count, ts`。
   月份归属一律以执行事件的 `ledger_file` 为准，不以模型名或任务配置里的“当前月”为准。
4. **按决策树判读**：
   - 没有关联到执行事件 → 只是未执行计划，凭证记 `PLAN_GENERATED_NOT_EXECUTED`，不认定读账；
   - 有执行事件 → 用 `PRAGMA database_list` 的文件定月份，用 `conn_id` 串起同一连接上的多次查询；
   - 对比 `birth_db_target` 与 `exec_db_id`：一致为常规同绑定；不一致即为跨绑定生成/执行（E3 型），重点核查 `bind_ctx` 嵌套、`plan.execute(db)`/`db.execute(plan)` 显式移交、后台线程与 `ThreadSafeDatabaseMetadata`；
   - 若现象是“上下文内切了月但旧计划仍读旧月”，对应 E2：`bind_ctx` 不回溯改写已构造计划，需在切绑定后重新构造计划，或执行时显式传入目标库。
5. **修复方向（供参考，不在本次改动内）**：后台任务以“执行时数据库句柄”为日志与审计锚点；跨月任务显式传库或在目标绑定内构造计划；不要依赖同名模型类的 `__name__` 做月份判定。

## 六、复现校验清单

脚本内置 16 条断言，覆盖：S1 零执行事件、两月 SQL 相同、朴素日志不可区分、计划无游标；S2 临时绑定切换与进入零 SQL；E1–E4 与 S4 的账本文件/真实行/月份；每次分发恰好一个执行事件；同一账本连接 id 稳定；未执行计划保持 `PLAN_GENERATED_NOT_EXECUTED`。任一失败脚本以退出码 `1` 结束，可直接接入 CI 或取证流水线。
