# 工单注销：关联依赖插件的按批准选择、回滚与保全核对

基于仓库自带的 Sequel `association_dependencies` 插件，演示工单（ticket）注销时如何
按**当次批准**选择关联处理动作，并用仓库自带的 **mock 适配器**记录真实 SQL 与钩子顺序，
再把这些 SQL 放到**本机 SQLite 客户端**回放，核对回滚、共用标签解除与保全留痕。

## 领域与关联语义

| 关联 | 类型 | 注销动作 | 插件时机 | 语义 |
| --- | --- | --- | --- | --- |
| `Ticket#attachments` | `one_to_many` | `:delete` | `before_destroy` | 独占附件，批准后单条 SQL 清理 |
| `Ticket#tags` | `many_to_many` | `:nullify` | `before_destroy` | 共用标签，只按关系键删 `ticket_tags` 行，标签实体与其他工单的关系保留 |
| `Ticket#intake_email` | `one_to_one` | `:destroy` | `before_destroy` | 独占来件，加载后销毁，自身前置/后置钩子完整执行（后置钩子用于失败注入） |

> 插件本身的时机规则见 `lib/sequel/plugins/association_dependencies.rb` 的
> `ASSOCIATION_MAPPING`：`one_to_many`/`many_to_many`/`one_to_one` 在 `before_destroy`，
> `many_to_one` 在 `after_destroy`。本场景三类关联都落在前置销毁段，其中来件的
> `:destroy` 会在内部再走一遍自己的前置+后置钩子。

## “依据当次批准选择”如何落地

依赖动作**不静态写死**在模型上。`CancellationService#build_operation_class`
（`cancellation_service.rb`）为每次注销构造一个一次性子类，再按批准项
（`APPROVAL_MAP`）调用 `add_association_dependencies` 只挂本次批准的动作：

- 批准 `purge_exclusive_attachments` → 才挂 `attachments: :delete`
- 批准 `unlink_shared_tags` → 才挂 `tags: :nullify`
- 批准 `purge_exclusive_intake` → 才挂 `intake_email: :destroy`

`partial_approval_only_unlink` 场景只批准标签解除，其 SQL 流里就只有
`DELETE FROM ticket_tags ...`，没有附件/来件的 DELETE，可直接对照验证裁剪生效。

## 失败、重试、重复提交与对照

固定样本（`schema.sql`）：T-1001 有 2 个独占附件、1 封独占来件，标签 `urgent(3001)`
由 T-1001 与对照工单 T-1002 共用，另有仅 T-1001 使用的 `vip(3002)`。

1. `failed_then_rolled_back`：来件 `after_destroy` 注入失败。已尝试附件清理与来件删除，
   异常冒泡后事务 `ROLLBACK`，标签解除因插件顺序（nullify 在 destroy 之后）尚未执行。
2. `retry_succeeded`：关闭失败注入并用新幂等键重试，`COMMIT`。附件/来件被清理、
   T-1001 的两条标签关系按关系键解除，标签实体与 T-1002→urgent 的关系保留。
3. `duplicate_suppressed`：再次提交已生效的幂等键，直接返回原回执，**零业务 SQL**。
4. `partial_approval_only_unlink`：只批准标签解除的独立对照，SQL 流只含关系表删除。

## 保全回执如何区分“尝试过 / 已回滚 / 最后生效”

回执写入**独立的审计 mock 库**，与业务事务物理隔离，因此业务回滚不影响留痕。
每张回执先以 `state=attempted` 插入，事务结束后更新为 `rolled_back` 或 `effective`，
并保存当次批准项、完整钩子顺序与真实 SQL 流（含 `BEGIN/ROLLBACK/COMMIT`）。
重复提交不产生新回执。审计 SQL 同样在 SQLite 回放，验证回滚那笔仍可被审阅。

## 运行

```sh
./run_all.sh
# 或分步：
ruby -I../lib run_demo.rb      # mock 记录，产出 artifacts/
ruby replay_verify.rb          # sqlite3 CLI 回放并断言行状态
```

仅依赖系统 `sqlite3` 命令行（无需 sqlite3 gem）。产物：

- `artifacts/demo_report.json`：各场景回执（钩子顺序 + 业务 SQL 流）
- `artifacts/sql/*.sql`：每个场景的真实业务 SQL 流（回放用，已补 SQLite 分号）
- `artifacts/sql/audit_receipts.sql`：保全回执 SQL
- `artifacts/replay/`：回放后的 SQLite 库与 `replay_summary.json` 断言结果

## SQLite 回放说明

mock 记录的是无分号裸 SQL，落盘回放时逐条补 `;`。sqlite3 CLI 遇到外键约束错误会停止
吞入后续输入，因此 `replay_verify.rb` 对预期失败场景用“失败语句之前的成功前缀 +
显式 `ROLLBACK`”在全新样本库重放，等价于 Sequel 捕获异常后的事务收尾，随后断言
全部样本行随回滚恢复。
