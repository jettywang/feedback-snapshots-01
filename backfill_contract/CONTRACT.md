# 补录审批契约（Backfill Approval Contract）

可执行版本，分两层：

| 层 | 工具 | 证明什么 | 入口 |
|----|------|----------|------|
| 模型/服务层 | `Sequel.mock`（无数据库） | 实际进入 `validate` 的 `validation_context`、校验钩子差异、发出的 SQL、事务边界 | `spec/01_mock_contexts_spec.rb` |
| 数据库层 | 本机 `sqlite3` CLI 重放录制 SQL | 真实 UNIQUE 约束、约束错误类型、回滚、最终行 | `spec/02_sqlite_replay.rb` |

一键执行：`./run_contract.sh`（产物全部落在 `evidence/`）。

## 1. 两条创建路径与 validation_context

`LedgerEntry`（`lib/ledger_entry.rb`）用 `validation_contexts` 插件区分：

- 普通创建：`validation_context == nil`，执行完整规则集，包括只有交互式用户才能满足的
  `confirmation_channel`、`operator_id`。
- 后台历史导入：`validation_context == :backfill_import`，豁免上述两条新规则，改用
  `legacy_source` 等导入侧规则；但共享的结构性规则（业务键非空、金额为整数、币种格式、
  状态枚举、引用长度）在两条路径上都执行。

mock 套件第 1、2 节用一个覆写 `validate` 的子类记录实际收到的 context，并断言：

- `valid?(validation_context: :backfill_import)` 与 `save(validation_context: ...)`
  进入钩子时拿到的就是同一个 context；
- 同一份历史记录在普通 context 下失败、在导入 context 下通过；
- 结构性规则在导入 context 下仍然生效。

## 2. 预览能证明什么，不能证明什么

预览是 `BackfillService#preview`，**只**做 `model.valid?(validation_context: :backfill_import)`：

预览能证明：

- 载荷满足/不满足当前模型在 `:backfill_import` 上下文下的全部 Ruby 校验；
- 失败时给出按字段归类的 `errors`。

预览**不能**证明（mock 与 SQLite 两层都显式断言）：

- 预览发出的 SQL 数量为 0（见 `evidence/recorded_sql.txt` 第一段），因此它没有、也不可能
  触碰数据库；
- 它无法判断业务键 `(tenant_id, external_ref)` 是否已存在——该保证只由
  `ledger_entries_business_key_u` UNIQUE 索引在真正 INSERT 时给出；
- 预览结论不长期有效：预览通过到提交之间，另一连接可以抢先写入同一业务键。

因此提交（`#commit`）必须在事务内**重新执行同上下文校验**，绝不复用预览结论当写入许可。

## 3. 只在真正提交时成立的约束

`sql/schema.sql` 中下列保证没有任何模型层等价物，只有提交时才成立：

- `ledger_entries_business_key_u`：`(tenant_id, external_ref)` 全局唯一；
- `NOT NULL`（业务键、金额、币种、时间戳）；
- `CHECK`（币种 `GLOB '[A-Z][A-Z][A-Z]'`、状态枚举、引用长度 1..128）；
- 审批表 `status` 枚举与外键 `ledger_entry_id REFERENCES ledger_entries(id)`。

模型校验是“早失败、给可读错误”，数据库约束是“最后防线、对所有写入方生效”。两者不互相替代。

## 4. 事务边界与提交顺序

`BackfillService#commit` 在单个 `db.transaction` 内按固定顺序执行（录制 SQL 见
`evidence/recorded_sql.txt`，重放脚本见 `sql/replay.sql`）：

1. `BEGIN`
2. INSERT `backfill_approvals`，`status='approved'`，此时尚未关联 ledger 行；
3. 重新 `valid?(:backfill_import)`，失败则抛内部 `RollbackPreview` → `ROLLBACK`，无 INSERT；
4. INSERT `ledger_entries`（受 UNIQUE 索引保护）；
5. UPDATE 审批行写入 `ledger_entry_id` 并置 `status='written'`；
6. `COMMIT`。

UNIQUE 冲突在第 4 步抛出 `Sequel::UniqueConstraintViolation`，整个事务回滚——
第 2 步的审批行也不会留下（SQLite 套件 C 场景从新连接验证计数为 0）。服务把该异常
转成审批拒绝结果，同时在 `Result#cause` 保留原始异常。

## 5. 三个演练场景

`spec/02_sqlite_replay.rb` 用两个独立 `sqlite3` 进程模拟两个连接，每个场景一个全新库文件：

- **A 只预览**：不执行任何 SQL，两表行数均为 0。
- **B 成功补录**：1 条 ledger 行 + 1 条 `written` 审批，审批的 `ledger_entry_id`
  等于真实 rowid，审批链可 JOIN 通。
- **C 预览成功后被抢先**：连接 2 先提交同一业务键；连接 1 重放完整提交事务，
  CLI 返回 `Runtime error ... UNIQUE constraint failed: ledger_entries.tenant_id,
  ledger_entries.external_ref (19)`；连接关闭后未提交事务回滚，最终只有 racer 一行、
  审批表为 0。该错误字符串与
  `lib/sequel/adapters/shared/sqlite.rb` 的 `DATABASE_ERROR_REGEXPS` 匹配，
  即 Sequel 会翻译成 `Sequel::UniqueConstraintViolation`。
- **D 回放文件本身**：把检入的 `sql/replay.sql` 占位符替换后逐语句执行，确认文件与
  服务真实输出保持一致。

## 6. 预览与最终写入不得混成一个操作

契约层面的硬性隔离：

- 服务只暴露 `preview` 与 `commit` 两个公开方法（mock 套件第 6 节断言方法清单）；
- `preview` 返回的 `Result` 不持有可写模型（`row` 恒为 nil），无法由它触发保存；
- `commit` 不接受预览对象作为授权，只接受载荷，并在事务内独立重新校验；
- 预览不开事务、不发 SQL；提交才开事务，两者之间没有共享会话或保存点。

## 7. 从审批记录到实际 INSERT 的证据保留

每次 `./run_contract.sh` 都会重建并保留以下证据链：

- `evidence/01_mock_contexts_spec.rb` 输出 → `evidence/01_mock_output.txt`：
  context、钩子、零 SQL 预览、事务语句顺序；
- `evidence/recorded_sql.txt`：mock 录制的三条路径完整 SQL（预览/成功/冲突），
  与 `sql/replay.sql` 一一对应；
- `evidence/02_sqlite_output.txt`：真实 CLI 的约束错误原文与每项行级断言；
- `evidence/sqlite-run/*.db`：每个场景留下的实际数据库文件，可用
  `sqlite3 evidence/sqlite-run/c_racer.db` 自行复查；
- `evidence/final_rows.txt`：成功场景的最终 ledger 行与审批行。

审批行本身是业务侧证据锚点：`payload` 冻结当时载荷、`requested_context` 记录所用
validation_context、`ledger_entry_id` 在 INSERT 成功后回填，形成
`backfill_approvals.ledger_entry_id → ledger_entries.id` 的可 JOIN 链路；失败提交
因事务回滚不留半条审批，避免出现“审批存在但行不存在”的悬空证据。
